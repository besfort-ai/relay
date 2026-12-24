// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mock "github.com/besfort-ai/relay/mock/snmp"
)

const (
	engineID = "\x80\x00\x1f\x88\x04made-up"
	first    = "a-first-password"
	second   = "a-second-password"
)

func agentV3() *mock.Agent {
	a := &mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: first, Priv: "aes128", PrivPassword: second, Engine: engineID}
	a.SetClock(7, 5000)
	return a
}

func configV3() Config {
	return Config{User: "besfort", Auth: "sha256", AuthPassword: first, Priv: "aes128", PrivPassword: second, Timeout: 300 * time.Millisecond}
}

func TestEveryWayToSignIn(t *testing.T) {
	for _, auth := range []string{"sha224", "sha256", "sha384", "sha512"} {
		for _, priv := range []string{"aes128", "aes256"} {
			if auth == "sha224" && priv == "aes256" {
				continue // the sum is too short to make this key
			}
			t.Run(auth+priv, func(t *testing.T) {
				a, cfg := agentV3(), configV3()
				a.Auth, a.Priv, cfg.Auth, cfg.Priv = auth, priv, auth, priv
				readsEverything(t, a, cfg)
			})
		}
	}
}

func TestSaysWhatIsWrong(t *testing.T) {
	for want, change := range wrong {
		for _, quiet := range []bool{false, true} {
			a, cfg := agentV3(), configV3()
			a.Quiet = quiet
			change(&cfg)
			_, err := open(t, start(t, a, values().Handler(), cfg)).Get(MustOID("1.3.6.1.2.1.1.5.0"))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v, want %q", err, want)
			}
		}
	}
	// After a signed answer the error names the passwords no more.
	a := agentV3()
	s := open(t, start(t, a, values().Handler(), configV3()))
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); err != nil {
		t.Fatal(err)
	}
	a.SetChange(func([]byte) []byte { return nil })
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, ErrNoAnswer) || strings.Contains(err.Error(), "password") {
		t.Errorf("a device that went away: %v", err)
	}
}

// wrong is what people get wrong, and what the error has to say about it.
var wrong = map[string]func(*Config){
	"does not know this user":   func(c *Config) { c.User = "somebody" },
	"check the first password":  func(c *Config) { c.AuthPassword = "another-password" },
	"check the second password": func(c *Config) { c.PrivPassword = "another-password" },
}

// Two requests at the same second must not share a salt, or both are encrypted with the same key and
// the same start.
func TestSaltIsNew(t *testing.T) {
	cfg := configV3()
	e, err := newEngine(&cfg, []byte(engineID), 7, 5000)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 20 {
		m, err := readV3(e.seal(&cfg, 7, nil))
		if err != nil || len(m.salt) != 8 || seen[string(m.salt)] {
			t.Fatalf("salt %x again, %v", m.salt, err)
		}
		seen[string(m.salt)] = true
	}
}

// Somebody on the network changes answers, sends an old one again or signs with another password.
func TestForgedAnswers(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	for what, attack := range map[string]func(a *mock.Agent, old []byte){
		"a changed byte":   func(a *mock.Agent, _ []byte) { a.SetChange(func(b []byte) []byte { b[len(b)-3] ^= 1; return b }) },
		"an old answer":    func(a *mock.Agent, old []byte) { a.SetChange(func([]byte) []byte { return bytes.Clone(old) }) },
		"another password": func(a *mock.Agent, _ []byte) { a.SignWith("a-guessed-password") },
		"no signature":     func(a *mock.Agent, _ []byte) { a.SignWith("") },
	} {
		t.Run(what, func(t *testing.T) {
			a := agentV3()
			s := open(t, start(t, a, values().Handler(), configV3()))
			sent := make(chan []byte, 10)
			a.SetChange(func(b []byte) []byte { sent <- bytes.Clone(b); return b })
			if _, err := s.Get(name); err != nil {
				t.Fatal(err)
			}
			<-sent // the first one only tells the id of the device
			attack(a, <-sent)
			if rows, err := s.Get(name); err == nil {
				t.Errorf("took a forged answer: %v", rows)
			}
		})
	}
}

// Answers made with the right keys, of which only one is the answer to the question.
func TestSignedAnswersThatDontCount(t *testing.T) {
	cfg := configV3()
	cfg.Address = "192.0.2.1"
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{c: c}
	device := func() *engine {
		e, err := newEngine(&cfg, []byte(engineID), 7, 5000)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	pdu := func(kind byte, id int64) []byte {
		row := wrap(tagSequence, MustOID("1.3.6").encode(), integer(1))
		return wrap(kind, integer(id), integer(0), integer(0), wrap(tagSequence, row))
	}
	good := device().seal(&cfg, 7, pdu(tagResponse, 7))
	if rows, err := s.readV3(device(), slices.Clone(good), 7, 7); err != nil || len(rows) != 1 {
		t.Fatalf("a good answer: %+v, %v", rows, err)
	}
	signed := func(flags byte, salt, data []byte) []byte {
		d := digests[cfg.Auth]
		sec := security{engine: []byte(engineID), boots: 7, time: 5000, user: []byte(cfg.User), sum: make([]byte, d.size), salt: salt}
		sec.sum = d.sum(device().auth, v3Message(7, flags, sec, data))
		return v3Message(7, flags, sec, data)
	}
	last := device()
	last.boots = math.MaxInt32
	for name, b := range map[string][]byte{
		"another message":  device().seal(&cfg, 6, pdu(tagResponse, 7)),
		"another request":  device().seal(&cfg, 7, pdu(tagResponse, 6)),
		"a report":         device().seal(&cfg, 7, pdu(tagReport, 7)),
		"without a cipher": signed(flagAuth, nil, scoped([]byte(engineID), pdu(tagResponse, 7))),
		"a short salt":     signed(flagAuth|flagPriv, []byte{1, 2, 3}, octets([]byte("something"))),
		"the last start":   last.seal(&cfg, 7, pdu(tagResponse, 7)),
		"more behind it":   append(slices.Clone(good), 0),
	} {
		if rows, err := s.readV3(device(), b, 7, 7); err == nil {
			t.Errorf("%s: accepted as %+v", name, rows)
		}
	}
	// "The time is wrong" makes the relay ask again, but only with the right signature.
	row := wrap(tagSequence, append(slices.Clone(reports), reportTime, 0).encode(), integer(1))
	report := device().seal(&cfg, 7, wrap(tagReport, integer(0), integer(0), integer(0), wrap(tagSequence, row)))
	if _, err := s.readV3(device(), slices.Clone(report), 7, 7); !errors.Is(err, errOutOfStep) {
		t.Errorf("a report about the time: %v", err)
	}
	other := device()
	other.auth = bytes.Repeat([]byte{1}, len(other.auth))
	if _, err := s.readV3(other, report, 7, 7); !errors.Is(err, errForged) {
		t.Errorf("the same with another signature: %v", err)
	}
	// Once the relay knows the clock of the device, an older time means an old answer.
	for name, clock := range map[string][2]int64{"before the last start": {6, 5000}, "long ago": {7, 5000 - 160}, "just now": {7, 5000 - 140}} {
		e, old := device(), device()
		if _, err := s.readV3(e, slices.Clone(good), 7, 7); err != nil {
			t.Fatal(err)
		}
		old.boots, old.time = clock[0], clock[1]
		if rows, err := s.readV3(e, old.seal(&cfg, 7, pdu(tagResponse, 7)), 7, 7); (err == nil) != (name == "just now") {
			t.Errorf("%s: %+v, %v", name, rows, err)
		}
	}
	for n := range good {
		if rows, err := s.readV3(device(), slices.Clone(good[:n]), 7, 7); err == nil {
			t.Errorf("cut off after %d bytes: accepted as %+v", n, rows)
		}
	}
}

// A device that restarts counts its starts, and one that was replaced has another id.
// After a reset it can count from the start again and still have the same id. Its answers can also
// arrive twice.
func TestDeviceStartsAgain(t *testing.T) {
	for _, twice := range []bool{false, true} {
		a := agentV3()
		a.Twice = twice
		c := start(t, a, values().Handler(), configV3())
		for n, change := range []func(){func() {}, func() { a.SetClock(8, 3) }, func() { a.SetClock(8, 9000) }, func() { a.SetClock(1, 10) },
			func() { a.SetClock(1, 9000) }, func() { a.SetClock(1, 10) }, func() { a.Replace(engineID + "-new") }} {
			change()
			if _, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0")); err != nil {
				t.Errorf("change %d, twice %v: %v", n, twice, err)
			}
		}
	}
}

// Somebody in between can say again and again that the device has started again. The relay must not
// go on asking for ever.
func TestAsksOnlyOnceMore(t *testing.T) {
	for _, reason := range []uint32{reportTime, reportEngine} {
		a := agentV3()
		var asked atomic.Int32
		a.SetChange(func(b []byte) []byte {
			asked.Add(1)
			m, err := readV3(b)
			if err != nil || m.flags&flagAuth == 0 {
				return b // the device's id
			}
			row := wrap(tagSequence, append(slices.Clone(reports), reason, 0).encode(), integer(1))
			pdu := wrap(tagReport, integer(0), integer(0), integer(0), wrap(tagSequence, row))
			return v3Message(m.id, 0, security{engine: m.engine, boots: m.boots, time: m.time}, scoped(m.engine, pdu))
		})
		ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
		defer stop()
		cfg := configV3()
		cfg.Timeout = time.Minute // nothing is sent again, so that only new tries count
		s, err := start(t, a, values().Handler(), cfg).Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); err == nil || ctx.Err() != nil || asked.Load() != 4 { // two tries, each with a question for the id
			t.Errorf("reason %d: %d requests, %v", reason, asked.Load(), err)
		}
	}
}

// The first answer has no signature. One to another question doesn't count, nor an id that can't be one.
func TestFirstAnswer(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	a := agentV3()
	var old []byte
	a.SetChange(func(b []byte) []byte {
		if old == nil {
			old = bytes.Clone(b)
		}
		return b
	})
	if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); err != nil {
		t.Fatal(err)
	}
	a.SetChange(func([]byte) []byte { return bytes.Clone(old) })
	if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); !errors.Is(err, ErrNoAnswer) || strings.Contains(err.Error(), "password") {
		t.Errorf("an answer to another question: %v", err)
	}
	for _, id := range []string{"four", strings.Repeat("x", 33)} {
		a := agentV3()
		a.Replace(id)
		if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); !errors.Is(err, errMalformed) {
			t.Errorf("a device id of %d bytes: %v", len(id), err)
		}
	}
}

func TestConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"no protection":       func(c *Config) { c.Auth, c.Priv = "", "" },
		"no encryption":       func(c *Config) { c.Priv = "" },
		"md5":                 func(c *Config) { c.Auth = "md5" },
		"des":                 func(c *Config) { c.Priv = "des" },
		"short password":      func(c *Config) { c.PrivPassword = "1234567" },
		"short first one":     func(c *Config) { c.AuthPassword = "1234567" },
		"long user":           func(c *Config) { c.User = strings.Repeat("x", 33) },
		"user and community":  func(c *Config) { c.Community = "x" },
		"neither":             func(c *Config) { *c = Config{Address: c.Address} },
		"a sum that is short": func(c *Config) { c.Auth, c.Priv = "sha224", "aes256" },
	} {
		cfg := configV3()
		cfg.Address = "192.0.2.1"
		change(&cfg)
		if _, err := NewClient(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzReadV3(f *testing.F) {
	cfg := configV3()
	e, err := newEngine(&cfg, []byte(engineID), 1, 1)
	if err != nil {
		f.Fatal(err)
	}
	pdu, _ := request{kind: getBulk, id: 1, names: []OID{MustOID("1.3.6.1.2.1.1")}, repetitions: 5}.encode()
	f.Add(e.seal(&cfg, 1, pdu))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if m, err := readV3(b); err == nil {
			_, _ = e.open(m)
		}
	})
}
