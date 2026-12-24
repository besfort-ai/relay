// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/relay/connectors/activedirectory"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/mock/directory"
)

const password = "right-7Kq2mW9x" // made up for the simulated directory

type lab struct {
	t    *testing.T
	dir  *directory.Server
	conn *activedirectory.Connector
	pin  string
	cert []byte
	url  string
	slow atomic.Bool  // searches take five seconds
	full atomic.Bool  // searches end with "too many", and with words of the server
	open atomic.Int32 // connections

	signIns atomic.Int32 // that reached the server
	answer  atomic.Int32 // to a sign-in, as an HTTP status, if not the usual one
	hold    sync.RWMutex // while it is locked, sign-ins get no answer
	raw     []byte       // the answer to a sign-in, byte for byte, if not the usual one
}

// counted counts the connections that are open.
type counted struct {
	net.Listener
	open *atomic.Int32
}

type countedConn struct {
	net.Conn
	open *atomic.Int32
}

func (l counted) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.open.Add(1)
	}
	return countedConn{c, l.open}, err
}

func (c countedConn) Close() error { c.open.Add(-1); return c.Conn.Close() }

func newLab(t *testing.T, people int) *lab {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	sum := sha256.Sum256(der)
	b := &lab{t: t, dir: directory.New(password, directory.Now, people), pin: devicetls.FormatPin(sum[:]), cert: der, url: "ldaps://" + l.Addr().String()}
	go directory.Serve(counted{l, &b.open}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b.slow.Load() && r.URL.Path == "/search" {
			time.Sleep(5 * time.Second)
		}
		if b.full.Load() && r.URL.Path == "/search" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("words of the server"))
			return
		}
		if r.URL.Path == "/bind" {
			b.signIns.Add(1)
			b.hold.RLock()
			defer b.hold.RUnlock()
			if b.raw != nil {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_, _ = conn.Write(b.raw)
				return
			}
			if code := b.answer.Load(); code != 0 {
				w.WriteHeader(int(code))
				return
			}
		}
		b.dir.ServeHTTP(w, r)
	}))
	b.conn = b.connect(b.pin, password)
	return b
}

func (l *lab) client(pin, password string) *activedirectory.Client {
	l.t.Helper()
	c, err := activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: l.url, User: directory.User, Password: password, PinSHA256: pin})
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *lab) connect(pin, password string) *activedirectory.Connector {
	l.t.Helper()
	conn, err := activedirectory.New(l.client(pin, password))
	if err != nil {
		l.t.Fatal(err)
	}
	return conn
}

// call calls a tool and decodes what the AI would get, after the guard.
func call[T any](l *lab, conn *activedirectory.Connector, tool, args string) (T, error) {
	l.t.Helper()
	var out T
	for _, t := range conn.Tools() {
		if t.Name != tool {
			continue
		}
		v, err := t.Call(context.Background(), json.RawMessage(args))
		if err != nil {
			return out, err
		}
		checked, err := guard.Check(v, 0)
		if err != nil {
			l.t.Fatal(err)
		}
		if checked.Truncated {
			l.t.Fatalf("%s %s: the answer is too large", tool, args)
		}
		return out, json.Unmarshal(checked.JSON, &out)
	}
	l.t.Fatalf("no tool %s", tool)
	return out, nil
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDomain(t *testing.T) {
	l := newLab(t, 3)
	d := must(call[activedirectory.Domain](l, l.conn, "ad_get_domain", `{}`))
	if d.Domain != "birkholm" || d.DN != directory.Base || d.Controller != "dc1.birkholm.example" || d.Level != "Windows Server 2016" ||
		d.MinLength != 12 || d.History != 24 || !d.Complex || d.Reversible || d.MaxAgeDays != 90 || d.MinAgeDays != 1 ||
		d.LockAfter != 10 || d.LockMinutes != 15 || d.LockWindow != 15 {
		t.Errorf("domain = %+v", d)
	}
	l.dir.Set(directory.Base, "maxPwdAge", "-9223372036854775808") // never
	if d := must(call[activedirectory.Domain](l, l.conn, "ad_get_domain", `{}`)); d.MaxAgeDays != 0 {
		t.Errorf("passwords that never expire: %v days", d.MaxAgeDays)
	}
	l.dir.Set(directory.Base, "maxPwdAge", "-432000000000") // 12 hours
	l.dir.Set(directory.Base, "lockoutDuration", "-300000000")
	if d := must(call[activedirectory.Domain](l, l.conn, "ad_get_domain", `{}`)); d.MaxAgeDays != 0.5 || d.LockMinutes != 0.5 {
		t.Errorf("12 hours are %v days, 30 seconds are %v minutes", d.MaxAgeDays, d.LockMinutes)
	}
	l.dir.Set(directory.Base, "minPwdAge", "0")
	l.dir.Set(directory.Base, "lockoutDuration", "0")
	if d := fmt.Sprint(must(l.conn.Overview(t.Context(), ""))); strings.Contains(d, "-0") {
		t.Errorf("0 has a minus sign: %s", d)
	}
	l.dir.Set(directory.Base, "maxPwdAge")
	if _, err := call[activedirectory.Domain](l, l.conn, "ad_get_domain", `{}`); !errors.Is(err, activedirectory.ErrIncomplete) {
		t.Errorf("a missing rule is not 0: %v", err)
	}
	for end := time.Now().Add(5 * time.Second); l.open.Load() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d connections are left open", l.open.Load())
		}
	}
}

// The gate lets nothing through that could change something or read a password.
func TestGate(t *testing.T) {
	number := ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "")
	operation := func(tag ber.Tag) *ber.Packet {
		return ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	}
	message := func(parts ...*ber.Packet) []byte {
		p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for _, part := range parts {
			p.AppendChild(part)
		}
		return p.Bytes()
	}
	for tag := range ber.Tag(31) {
		want := tag == ldap.ApplicationBindRequest || tag == ldap.ApplicationUnbindRequest || tag == ldap.ApplicationAbandonRequest
		if got := activedirectory.Allowed(message(number, operation(tag))); got != want {
			t.Errorf("operation %d allowed: %v", tag, got)
		}
	}
	ask := func(filter string, controls []ldap.Control, attributes ...string) []byte {
		here, there := net.Pipe()
		defer there.Close()
		client := ldap.NewConn(here, true)
		client.Start()
		go func() {
			_, _ = client.Search(ldap.NewSearchRequest(directory.Base, 2, 0, 0, 0, false, filter, attributes, controls))
		}()
		p, err := ber.ReadPacket(there)
		if err != nil {
			t.Fatal(err)
		}
		return p.Bytes()
	}
	search := func(attributes ...string) []byte { return ask("(cn=x)", nil, attributes...) }
	good := ask("(&(|(cn=a*b)(!(name=*)))(pwdLastSet>=1)(pwdLastSet<=2)(memberOf=x))", []ldap.Control{ldap.NewControlPaging(5)}, "description", "member;range=1500-*")
	if !activedirectory.Allowed(good) {
		t.Error("an ordinary search is refused")
	}
	remove := operation(ldap.ApplicationDelRequest)
	for name, b := range map[string][]byte{
		"all attributes": search(), "all by a star": search("*"), "a second message behind it": slices.Concat(good, message(number, remove)),
		"half a message": good[:len(good)-1], "no number": message(remove, operation(ldap.ApplicationUnbindRequest)),
		"a third part": message(number, operation(ldap.ApplicationUnbindRequest), remove), "nothing": nil, "text": []byte("DELETE / HTTP/1.1"),
	} {
		if activedirectory.Allowed(b) {
			t.Errorf("%s: allowed", name)
		}
	}
	for _, a := range directory.SecretAttributes {
		if activedirectory.Allowed(search("description", a)) || activedirectory.Allowed(search(a+";range=0-*")) {
			t.Errorf("a search for %s is allowed", a)
		}
		// Whether a filter matches tells something about the value.
		for _, form := range []string{"(%s=*)", "(%s=a)", "(%s=a*)", "(%s>=a)", "(%s<=a)", "(%s~=a)", "(%s:=a)", "(&(cn=x)(|(cn=y)(!(%s=a*))))", "(%s;binary=a)"} {
			if f := fmt.Sprintf(form, a); activedirectory.Allowed(ask(f, nil, "name")) {
				t.Errorf("the filter %s is allowed", f)
			}
		}
	}
	paging := ldap.NewControlPaging(5)
	for name, controls := range map[string][]ldap.Control{
		"sorted by another attribute": {ldap.NewControlServerSideSortingWithSortKeys([]*ldap.SortKey{{AttributeType: "name"}})},
		"an unknown control":          {paging, ldap.NewControlString("1.2.3.4", true, "")},
	} {
		if activedirectory.Allowed(ask("(cn=x)", controls, "name")) {
			t.Errorf("%s: allowed", name)
		}
	}
}

// The gate really is on the connection, whatever the code above it tries.
func TestNothingElseLeavesTheRelay(t *testing.T) {
	l := newLab(t, 3)
	c := l.client(l.pin, password)
	for name, do := range map[string]func(*ldap.Conn) error{
		"delete": func(c *ldap.Conn) error { return c.Del(ldap.NewDelRequest(directory.Base, nil)) },
		"change": func(c *ldap.Conn) error { return c.Modify(ldap.NewModifyRequest(directory.Base, nil)) },
		"all attributes": func(c *ldap.Conn) error {
			_, err := c.Search(ldap.NewSearchRequest(directory.Base, 0, 0, 0, 0, false, "(cn=x)", nil, nil))
			return err
		},
	} {
		before := len(l.dir.Requests())
		if err := c.Try(t.Context(), do); !errors.Is(err, activedirectory.ErrNotReadOnly) {
			t.Errorf("%s: %v", name, err)
		}
		if got := l.dir.Requests()[before:]; len(got) != 2 { // the sign-in and the first search of every session
			t.Errorf("%s: the directory got %q", name, got)
		}
	}

}

func TestNoPartOfAnAnswerIsUsed(t *testing.T) {
	l := newLab(t, 3)
	c := l.client(l.pin, password)
	c.Limit(100)
	nothing := func(*ldap.Conn) error { return nil }
	if err := c.Try(t.Context(), nothing); !errors.Is(err, activedirectory.ErrIncomplete) {
		t.Errorf("more than the relay reads: %v", err)
	}
	l.full.Store(true)
	if err := l.client(l.pin, password).Try(t.Context(), nothing); !errors.Is(err, activedirectory.ErrIncomplete) || strings.Contains(err.Error(), "words") {
		t.Errorf("cut by the server: %v", err)
	}
}

func TestConnection(t *testing.T) {
	l := newLab(t, 3)
	if _, err := call[activedirectory.Domain](l, l.connect(strings.Repeat("00:", 31)+"00", password), "ad_get_domain", `{}`); err == nil || !strings.Contains(err.Error(), "pinned") || len(l.dir.Requests()) > 0 {
		t.Errorf("another certificate: %v, requests %v", err, l.dir.Requests())
	}
	if _, err := call[activedirectory.Domain](l, l.connect("", password), "ad_get_domain", `{}`); err == nil || !strings.Contains(err.Error(), "certificate") || len(l.dir.Requests()) > 0 {
		t.Errorf("a certificate nobody vouches for: %v, requests %v", err, l.dir.Requests())
	}
	if _, err := call[activedirectory.Domain](l, l.connect(l.pin, "wrong"), "ad_get_domain", `{}`); err == nil || !strings.Contains(err.Error(), "refuses the account") {
		t.Errorf("a wrong password: %v", err)
	}
	own := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(own, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.cert}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := activedirectory.DeviceConfig{Name: "office", URL: l.url, User: directory.User, Password: password, CAFile: own, Timeout: time.Second}
	c := must(activedirectory.NewClient(cfg))
	if err := c.Try(t.Context(), func(*ldap.Conn) error { return nil }); err != nil {
		t.Errorf("an own certificate authority: %v", err)
	}
	// The server gets a time limit too, also when the relay waits for less than a second.
	cfg.Timeout = 900 * time.Millisecond
	if err := must(activedirectory.NewClient(cfg)).Try(t.Context(), func(*ldap.Conn) error { return nil }); err != nil || !strings.Contains(l.dir.Requests()[len(l.dir.Requests())-1], "seconds=1") {
		t.Errorf("a short time limit: %v, %q", err, l.dir.Requests())
	}
	for _, c := range []activedirectory.DeviceConfig{
		{Name: "a", URL: "ldap://dc1.example", User: "u", Password: "p"}, {Name: "a", URL: "ldaps://dc1.example/x", User: "u", Password: "p"},
		{Name: "a", URL: "ldaps://dc1.example", User: "u"}, {Name: "a", URL: "ldaps://dc1.example", Password: "p"},
	} {
		if _, err := activedirectory.NewClient(c); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
	// A call that is canceled ends at once, also in the middle of a search.
	l.slow.Store(true)
	if err := c.Try(t.Context(), func(*ldap.Conn) error { return nil }); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
		t.Errorf("a server that is too slow: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := l.conn.Overview(ctx, ""); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > time.Second {
		t.Errorf("a canceled call: %v after %s", err, time.Since(began))
	}
}

// signer signs in to a lab, with a clock of its own.
type signer struct {
	*lab
	c     *activedirectory.Client
	ahead atomic.Int64
}

func newSigner(t *testing.T, timeout time.Duration) *signer {
	t.Helper()
	s := &signer{lab: newLab(t, 3)}
	var err error
	s.c, err = activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: s.url, User: directory.User, Password: password, PinSHA256: s.pin, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now() // stands still, however slow this computer is
	s.c.Clock(func() time.Time { return start.Add(time.Duration(s.ahead.Load())) })
	return s
}

func (s *signer) wait(d time.Duration) { s.ahead.Add(int64(d)) }

func (s *signer) try(ctx context.Context) error {
	return s.c.Try(ctx, func(*ldap.Conn) error { return nil })
}

// ask makes some calls at once. want is a part of the error, or empty. signIns is how many
// reached the server so far.
func (s *signer) ask(what string, calls int, want string, signIns int32) {
	s.t.Helper()
	var all sync.WaitGroup
	for range calls {
		all.Go(func() {
			if err := s.try(s.t.Context()); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				s.t.Errorf("%s: %v", what, err)
			}
		})
	}
	all.Wait()
	if got := s.signIns.Load(); got != signIns {
		s.t.Errorf("%s: %d sign-ins so far, want %d", what, got, signIns)
	}
}

const refused, silent = "refuses the account", "did not answer in time; the domain may count that"

// A domain counts the wrong passwords and locks the account, for everybody who uses it.
func TestARefusedAccountIsNotTriedAgain(t *testing.T) {
	s := newSigner(t, 20*time.Second)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("ten calls at once", 10, refused, 1)
	s.answer.Store(0)
	s.wait(activedirectory.SecondTry - time.Second)
	s.ask("unlocked, but too early", 10, refused, 1)
	s.wait(time.Second)
	s.ask("unlocked", 10, "", 11)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("refused later", 10, refused, 12)
	s.wait(activedirectory.SecondTry)
	s.answer.Store(http.StatusServiceUnavailable)
	s.ask("an answer, but not about the account", 1, "error 52", 13)
	s.ask("right after it", 1, refused, 13)
	s.wait(activedirectory.SecondTry)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("the second try", 10, refused, 14)
	s.answer.Store(0)
	s.wait(100 * activedirectory.SecondTry)
	s.ask("no third try", 10, refused, 14)
}

// Other errors are no reason to hold back.
func TestABusyDomain(t *testing.T) {
	s := newSigner(t, 20*time.Second)
	for i, c := range []struct {
		status int32
		want   string
	}{{http.StatusTooManyRequests, "error 51"}, {http.StatusServiceUnavailable, "error 52"}, {http.StatusForbidden, "error 50"}, {0, ""}} {
		s.answer.Store(c.status)
		s.ask(c.want, 1, c.want, int32(i+1))
	}
}

// A sign-in without an answer may have counted.
func TestASilentDomain(t *testing.T) {
	s := newSigner(t, 500*time.Millisecond)
	s.hold.Lock()
	begin := time.Now()
	s.ask("ten calls at once", 10, silent, 1)
	if took := time.Since(begin); took > 4*time.Second { // one after the other they would take five
		t.Errorf("ten calls at once took %s", took)
	}
	s.wait(activedirectory.SecondTry - time.Second)
	s.ask("too early", 1, silent, 1)
	for n := range int32(3) { // it never stops for good
		s.wait(activedirectory.SecondTry)
		s.ask("still silent", 1, silent, n+2)
	}
	s.hold.Unlock()
	s.wait(activedirectory.SecondTry)
	s.ask("back again", 10, "", 14)

	s = newSigner(t, 500*time.Millisecond)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("refused", 1, refused, 1)
	s.hold.Lock()
	defer s.hold.Unlock()
	for range 3 {
		s.wait(activedirectory.SecondTry)
		s.ask("the second try, without an answer", 1, refused, 2)
	}
}

// A call that ends takes nothing with it: the sign-in goes on, and its answer counts.
func TestACanceledSignIn(t *testing.T) {
	for _, c := range []struct {
		answer    int32
		want      string
		signedIns int32
	}{{http.StatusUnauthorized, refused, 1}, {0, "", 2}} {
		s := newSigner(t, 20*time.Second)
		s.answer.Store(c.answer)
		s.hold.Lock()
		first, cancel := context.WithCancel(t.Context())
		ended := make(chan error, 1)
		go func() { ended <- s.try(first) }()
		for s.signIns.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
		begin := time.Now()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled while it signs in: %v", err)
		}
		for range 3 {
			waiting, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
			if err := s.try(waiting); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("canceled while it waits: %v", err)
			}
			stop()
		}
		if took := time.Since(begin); took > 10*time.Second {
			t.Errorf("the calls ended after %s", took)
		}
		s.hold.Unlock()
		s.ask("the next call", 1, c.want, c.signedIns)
		for end := time.Now().Add(10 * time.Second); s.open.Load() > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d connections stay open", s.open.Load())
			}
		}
	}
}

// Answers that no domain controller gives are refused.
func TestStrangeAnswers(t *testing.T) {
	nested := func(levels int) *ber.Packet {
		p := ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "x", "")
		for range levels {
			outer := ber.NewSequence("")
			outer.AppendChild(p)
			p = outer
		}
		return p
	}
	signedIn := func(extra *ber.Packet) []byte { // right but for what comes behind
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "")
		op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		op.AppendChild(extra)
		m := ber.NewSequence("")
		m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
		m.AppendChild(op)
		return m.Bytes()
	}
	text := func(size int) *ber.Packet {
		return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, strings.Repeat("x", size), "")
	}
	for _, c := range []struct {
		what, want string
		answer     []byte
	}{
		{"as many levels as it reads", "", signedIn(nested(13))},
		{"one level more", "not LDAP", signedIn(nested(14))},
		{"a large part", "", signedIn(text(4<<20 - 100))},
		{"a part that is too large", "larger than 4 MB", signedIn(text(4 << 20))},
	} {
		l := newLab(t, 3)
		l.raw = c.answer
		if err := l.client(l.pin, password).Try(t.Context(), func(*ldap.Conn) error { return nil }); c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}
