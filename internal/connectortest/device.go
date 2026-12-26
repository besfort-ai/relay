// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"
)

// request is what the device saw of one request.
type request struct {
	tool         string // the tool that was running, if any
	method, path string
	address      string // as it was sent, with what follows the ?
	query        string // what follows the ? in the address
	body         string
	override     bool // a header asks for more than the method says
}

// answer is what the simulated device wants to send: data, never a page, because it can hold parts of the request.
type answer struct {
	code   int
	header http.Header
	body   []byte
}

func (a answer) write(w http.ResponseWriter) {
	maps.Copy(w.Header(), a.header)
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(a.code)
	_, _ = w.Write(a.body)
}

type answerFunc func(w http.ResponseWriter, r *http.Request, real answer)

// device serves a simulation over TLS, records every request and can spoil the answers.
type device struct {
	url         string
	certificate []byte
	speaksHTTP  bool
	stop        func()

	mu       sync.Mutex
	tool     string
	requests []request
	answer   answerFunc
	spoiled  bool
}

func startDevice(sim Simulation) (*device, error) {
	cert, err := newCertificate()
	if err != nil {
		return nil, err
	}
	d := &device{certificate: cert.Certificate[0]}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body = io.NopCloser(bytes.NewReader(body))
		seen := request{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, address: r.RequestURI, body: string(body)}
		for name := range r.Header {
			if strings.Contains(strings.ToLower(name), "method") {
				seen.override = true
			}
		}
		d.mu.Lock()
		seen.tool = d.tool
		d.requests = append(d.requests, seen)
		change := d.answer
		d.mu.Unlock()

		rec := httptest.NewRecorder()
		sim.Handler.ServeHTTP(rec, r)
		real := answer{code: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
		if change == nil {
			real.write(w)
			return
		}
		change(w, r, real)
	})
	if sim.ServePackets != nil {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ended := make(chan struct{})
		go func() { sim.ServePackets(conn, handler); close(ended) }()
		d.url, d.stop = "udp://"+conn.LocalAddr().String(), func() { _ = conn.Close(); <-ended }
		return d, nil
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if sim.Serve != nil {
		l, err := tls.Listen("tcp", "127.0.0.1:0", config)
		if err != nil {
			return nil, err
		}
		ended := make(chan struct{})
		go func() { sim.Serve(l, handler); close(ended) }()
		d.url, d.stop = "https://"+l.Addr().String(), func() { _ = l.Close(); <-ended }
		return d, nil
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = config
	srv.StartTLS()
	d.speaksHTTP = true
	d.url, d.stop = srv.URL, func() { srv.CloseClientConnections(); srv.Close() }
	return d, nil
}

// newCertificate gives each device its own certificate. Otherwise a late request
// to a closed device could reach the next one on the same port.
func newCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

func (d *device) close() { d.stop() }

func (d *device) pin() string {
	return fmt.Sprintf("%x", sha256.Sum256(d.certificate))
}

func (d *device) setAnswer(f answerFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answer, d.spoiled = f, false
}

// spoil changes the answers of one address, until the next setAnswer or spoil.
func (d *device) spoil(address string, f answerFunc) {
	d.setAnswer(func(w http.ResponseWriter, r *http.Request, real answer) {
		if r.URL.RequestURI() != address {
			real.write(w)
			return
		}
		d.mu.Lock()
		d.spoiled = true
		d.mu.Unlock()
		f(w, r, real)
	})
}

// reached reports whether a spoiled answer went out.
func (d *device) reached() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.spoiled
}

func (d *device) setTool(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tool = name
}

func (d *device) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.requests)
}

func (d *device) seen() []request {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.requests)
}

// editJSON answers with the real answer after edit changed it.
func editJSON(edit func(v any) any) answerFunc {
	return func(w http.ResponseWriter, _ *http.Request, real answer) {
		if v, ok := decode(real.body); ok {
			real.body, _ = json.Marshal(edit(v)) // it came from JSON, so this works
		}
		real.write(w)
	}
}

func decode(b []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err == nil
}

// hasObject reports whether v holds an object, where a field can be added.
func hasObject(v any) bool {
	if list, ok := v.([]any); ok {
		return slices.ContainsFunc(list, hasObject)
	}
	_, ok := v.(map[string]any)
	return ok
}

// field is one position in the device's answers, for example rules[].name in
// what it sends for /rules. The address includes what follows the question mark. All items of a list share their positions.
type field struct{ address, name string }

func (f field) String() string { return f.name + " of " + f.address }

// eachValue replaces every single value in v by what change returns for it.
func eachValue(v any, name string, change func(name string, old any) any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = eachValue(child, strings.TrimPrefix(name+"."+k, "."), change)
		}
	case []any:
		for i, child := range t {
			t[i] = eachValue(child, name+"[]", change)
		}
	default:
		return change(name, v)
	}
	return v
}

// setField answers with the real answer, but with value in this one field.
func setField(f field, value any) answerFunc {
	return editJSON(func(v any) any {
		return eachValue(v, "", func(name string, old any) any {
			if name == f.name {
				return value
			}
			return old
		})
	})
}

// addFields sets these fields in every object, also when it did not have them.
func addFields(names []string, text string) func(any) any {
	var walk func(v any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				t[k] = walk(child)
			}
			for _, n := range names {
				t[n] = text
			}
		case []any:
			for i, child := range t {
				t[i] = walk(child)
			}
		}
		return v
	}
	return walk
}
