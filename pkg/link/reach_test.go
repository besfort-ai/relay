// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	proxyText = "TEXT-OF-THE-PROXY"
	password  = "made-up-password"
)

// quotes finds what a message must never have, whoever is on the way.
func quotes(message string) string {
	for _, not := range []string{proxyText, password, "malformed", "WebSocket protocol", "handshake"} {
		if strings.Contains(message, not) {
			return not
		}
	}
	return ""
}

// says answers with these bytes, whether they are HTTP or not.
func says(answer string) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, answer)
	}
}

// opens lets the relay through, but makes the certificate itself and answers in place of the server.
func opens(cert tls.Certificate, then func(net.Conn)) func(net.Conn) {
	return func(c net.Conn) {
		says("HTTP/1.1 200 " + proxyText + "\r\n\r\n")(c)
		inner := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if inner.Handshake() == nil {
			then(inner)
		}
	}
}

// selfSigned makes a certificate that signs itself.
func selfSigned(t *testing.T, like x509.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	like.SerialNumber, like.IsCA, like.BasicConstraintsValid = big.NewInt(1), true, true
	if like.NotAfter.IsZero() {
		like.NotAfter = time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, &like, &like, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Whatever a proxy does instead of passing the connection on, the relay says it in its own words.
func TestAProxyInTheWay(t *testing.T) {
	here := []net.IP{net.IPv4(127, 0, 0, 1)}
	known := httptest.NewTLSServer(nil).TLS.Certificates[0] // the relay in this test trusts it
	long := strings.Repeat("ab", maxName)
	const strange = "the answer is not one of a Besfort server"
	for name, c := range map[string]struct {
		proxy           func(net.Conn) // nil: nobody is there
		enroll, connect string         // connect is empty when it is the same
	}{
		"nobody":             {nil, "no connection to the proxy in HTTPS_PROXY: ", ""},
		"never answers":      {func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }, "neither the server nor the proxy in HTTPS_PROXY answered in time", ""},
		"wants a sign-in":    {says("HTTP/1.1 407 " + proxyText + "\r\n\r\n" + proxyText), "the proxy wants a sign-in, and HTTPS_PROXY has none or a wrong one", ""},
		"blocks the address": {says("HTTP/1.1 403 " + proxyText + "\r\n\r\n" + proxyText), "the proxy does not let the relay through to the server (status 403)", ""},
		"no server behind":   {says("HTTP/1.1 503 " + proxyText + "\r\n\r\n"), "the proxy did not reach the server either (status 503)", ""},
		"broken status":      {says("HTTP/1.1 " + proxyText + "\r\n\r\n"), strange, ""},
		"broken header":      {says("HTTP/1.1 200 OK\r\n" + proxyText + "\r\n\r\n"), strange, ""},
		"no HTTPS behind": {func(c net.Conn) {
			says("HTTP/1.1 200 OK\r\n\r\n")(c)
			says("HTTP/1.1 400 " + proxyText + "\r\n\r\n")(c)
		}, "there is no HTTPS at this address", ""},
		"cuts":            {opens(known, func(net.Conn) {}), errCut.Error(), ""},
		"cuts early":      {opens(known, func(net.Conn) {}), errCut.Error(), ""},
		"shows a page":    {opens(known, says("HTTP/1.1 403 "+proxyText+"\r\n\r\n"+proxyText)), "the server answered with status 403 and not as", "answered with status 403 and did not connect"},
		"broken redirect": {opens(known, says("HTTP/1.1 302 Found\r\nLocation: http://%zz"+proxyText+"\r\n\r\n")), strange, ""},
		"broken upgrade": {opens(known, says("HTTP/1.1 101 Switching Protocols\r\nConnection: "+proxyText+"\r\n\r\n")),
			"the server answered with status 101 and not as", strange},
		"no WebSocket": {opens(known, says("HTTP/1.1 426 "+proxyText+"\r\nContent-Length: 0\r\n\r\n")),
			"the server answered with status 426 and not as", "does not pass WebSocket connections"},
		"certificate for another name": {opens(selfSigned(t, x509.Certificate{DNSNames: []string{proxyText + ".example.com"}}), nil),
			"the certificate is made for another name than 127.0.0.1", ""},
		"an old certificate": {opens(selfSigned(t, x509.Certificate{IPAddresses: here, NotAfter: time.Now().Add(-time.Hour), Subject: pkix.Name{CommonName: proxyText}}), nil),
			"the server cannot be reached: its certificate expired on ", ""},
		"its own authority": {opens(selfSigned(t, x509.Certificate{IPAddresses: here, Subject: pkix.Name{CommonName: "Company\n\x1b[31m\u202e" + long}}), nil),
			`certificate signed by unknown authority. The certificate names "CN=Company\n\x1b[31m\u202e` + long[:maxName-len("CN=Company\n\x1b[31m.")] + `" as its authority`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t)
			id, key, err := Enroll(t.Context(), s.url, s.network, "code", "office")
			if err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if c.proxy == nil {
				_ = l.Close()
			}
			go func() {
				for {
					in, err := l.Accept()
					if err != nil {
						return
					}
					go func() { c.proxy(in); _ = in.Close() }()
				}
			}()
			s.network.Proxy = &url.URL{Scheme: "http", User: url.UserPassword("somebody", password), Host: l.Addr().String()}
			check := func(what string, err error, want string) {
				t.Helper()
				if err == nil || !strings.HasPrefix(err.Error(), "the se") || !strings.Contains(err.Error(), want) || quotes(err.Error()) != "" {
					t.Errorf("%s: %v, want %q and nothing of the proxy", what, err, want)
				}
			}
			tries := t.Context()
			if name == "cuts early" { // the request waits until the connection is gone
				tries = httptrace.WithClientTrace(tries, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { time.Sleep(100 * time.Millisecond) }})
			}
			ctx, cancel := context.WithTimeout(tries, time.Second)
			_, _, err = Enroll(ctx, s.url, s.network, "code", "office")
			cancel()
			check("enroll", err, c.enroll)
			if c.connect == "" {
				c.connect = c.enroll
			}
			r := &Relay{Server: s.url, Network: s.network, ID: id, Key: key, Version: "1.2.3", Tools: readTools, Run: (&tools{}).run, times: fast}
			var reached atomic.Bool
			err = r.once(tries, s.url, &reached)
			if reached.Load() != (c.proxy != nil) { // each of these proxies takes the connection, whatever it does then
				t.Errorf("reached is %v", reached.Load())
			}
			if name == "no WebSocket" {
				err = fmt.Errorf("the server cannot be reached: %w", err)
			}
			check("connect", err, c.connect)
		})
	}
}

// A connection that ends without a farewell has a plain reason, whether it was closed or reset.
func TestAConnectionThatIsCut(t *testing.T) {
	for _, linger := range []int{-1, 0} { // 0 resets it
		s := newSite(t)
		id, key, err := Enroll(t.Context(), s.url, s.network, "code", "office")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		tunnel := make(chan *net.TCPConn, 1)
		go func() {
			in, err := l.Accept()
			_ = l.Close()
			if err != nil {
				return
			}
			says("HTTP/1.1 200 OK\r\n\r\n")(in)
			if out, err := net.Dial("tcp", strings.TrimPrefix(s.url, "https://")); err == nil {
				go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
				go func() { _, _ = io.Copy(in, out) }()
			}
			tunnel <- in.(*net.TCPConn)
		}()
		s.network.Proxy = &url.URL{Scheme: "http", Host: l.Addr().String()}
		r := &Relay{Server: s.url, Network: s.network, ID: id, Key: key, Version: "1.2.3", Tools: readTools, Run: (&tools{}).run, times: fast}
		connected, over := make(chan error, 10), make(chan error, 1)
		r.Changed = func(err error) { connected <- err }
		go func() { over <- r.Connect(t.Context()) }()
		if err := soon(t, connected); err != nil {
			t.Fatal(err)
		}
		c := soon(t, tunnel)
		_ = c.SetLinger(linger)
		_ = c.Close()
		if err := soon(t, connected); !errors.Is(err, errCut) {
			t.Errorf("linger %d: %v", linger, err)
		}
	}
}

// Whoever is just sending when the connection is cut gives the same reason.
func TestSendingIntoAConnectionThatIsCut(t *testing.T) {
	server, over, _ := answering(t, t.Context(), fast, func(context.Context, Call) Result { return Result{} })
	_ = server.ws.CloseNow()
	if err := server.send(t.Context(), message{Kind: kindPing}); !errors.Is(err, errCut) {
		t.Error(err)
	}
	if err := soon(t, over); !errors.Is(err, errCut) {
		t.Error(err)
	}
}

// An address that was not written right is named as the problem, and never shown.
func TestTheAddressOfTheProxy(t *testing.T) {
	const at = "@proxy.example.com:8080"
	ask := &http.Request{URL: &url.URL{Scheme: "https", Host: "besfort.example.com"}}
	for _, text := range []string{
		"http://me:12?" + password + at, "http://me:12/" + password + at, "http://me:12#" + password + at, "http://me:12?a/" + password + at, "me:%zz" + password + at,
	} {
		u, err := url.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		n := Network{Proxy: u}
		if to, err := n.proxy(ask); to != nil || !errors.Is(err, errProxyAddress) {
			t.Errorf("%s: %v, %v", text, to, err)
		}
		if _, _, err := Enroll(t.Context(), "https://besfort.example.com", n, "code", "office"); err == nil || !strings.Contains(err.Error(), errProxyAddress.Error()) || strings.Contains(err.Error(), "12") {
			t.Errorf("%s: %v", text, err)
		}
	}
	for text, want := range map[string]bool{
		"": false, "proxy.example.com:8080": false, "http://proxy.example.com:8080/": false, "http://me:p%40ss%3F" + at: false,
		"http://me:%zz" + password + at: true, "http://me:p^%" + password + at: true,
	} {
		t.Setenv("HTTPS_PROXY", text)
		err := Network{}.notReached("http://localhost", io.EOF)
		if got := strings.Contains(err.Error(), "The relay used no proxy, because "+errProxyAddress.Error()); got != want || quotes(err.Error()) != "" {
			t.Errorf("%s: %v", text, err)
		}
	}
	if (Network{}).client().Transport.(*http.Transport).Proxy == nil {
		t.Error("HTTPS_PROXY is not used")
	}
}

// Every kind of problem has words of our own, and nothing else gets out.
func TestReasons(t *testing.T) {
	n := Network{Proxy: &url.URL{Scheme: "http", Host: "proxy.example.com"}}
	for want, err := range map[string]error{
		"the server cannot be reached: its name is not known in this network (DNS)":                                              &net.OpError{Op: "dial", Err: &net.DNSError{Name: proxyText, IsNotFound: true}},
		"the server cannot be reached: this computer could not look up its name (DNS). Look at the name server that is set here": &net.OpError{Op: "dial", Err: &net.DNSError{Name: proxyText, IsTemporary: true}},
		"the server cannot be reached: the other end refused the encrypted connection":                                           &net.OpError{Op: "remote error", Err: errors.New(proxyText)},
		"the server cannot be reached: the certificate is not valid":                                                             &tls.CertificateVerificationError{Err: errors.New(proxyText)},
		"the server cannot be reached: no connection to the proxy in HTTPS_PROXY: its name is not known in this network (DNS)":   &net.OpError{Op: "proxyconnect", Err: &net.DNSError{Name: proxyText, IsNotFound: true}},
		"the server cannot be reached: no connection to the proxy in HTTPS_PROXY: it did not answer in time":                     &net.OpError{Op: "proxyconnect", Err: context.DeadlineExceeded},
		"the server cannot be reached: the answer is not one of a Besfort server":                                                errors.New(proxyText),
		"the server cannot be reached: neither the server nor the proxy in HTTPS_PROXY answered in time":                         &url.Error{URL: proxyText, Err: context.DeadlineExceeded},
	} {
		if got := n.notReached("https://besfort.example.com", err).Error(); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
	if got := n.notReached("http://localhost", context.DeadlineExceeded).Error(); got != "the server cannot be reached: it did not answer in time" {
		t.Error(got) // no proxy on this way
	}
	if err := n.notReached("https://besfort.example.com", &url.Error{Err: context.Canceled}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
