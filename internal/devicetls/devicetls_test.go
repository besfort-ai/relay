// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/internal/connectortest"
)

// A domain controller without a certificate takes the connection and ends it at once.
func TestLDAPSWithoutACertificate(t *testing.T) {
	for _, reset := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = conn.Read(make([]byte, 4096)) // the relay's first message
				if reset {
					_ = conn.(*net.TCPConn).SetLinger(0)
				}
				_ = conn.Close()
			}
		}()
		const why = "has no certificate for LDAPS yet"
		if _, _, err := FetchPin(t.Context(), "ldaps://"+l.Addr().String()); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("reset %v: %v", reset, err)
		}
		if _, _, err := FetchPin(t.Context(), "https://"+l.Addr().String()); err == nil || strings.Contains(err.Error(), "LDAPS") {
			t.Errorf("another device, reset %v: %v", reset, err)
		}
	}
}

func TestErrorLDAPS(t *testing.T) {
	for want, err := range map[string]error{
		"the name dc1.example.lan is not known in the relay's network; check it, and that this computer asks a name server that knows the domain":                                                                                             &net.OpError{Op: "dial", Err: &net.DNSError{Name: "dc1.example.lan", IsNotFound: true}},
		"the name server of the relay's computer could not say where dc1.example.lan is; check that name server":                                                                                                                              &net.OpError{Op: "dial", Err: &net.DNSError{Name: "dc1.example.lan"}},
		"the connection broke off before it was encrypted. Check the port in url first: LDAPS uses 636. If it is right, the domain controller probably has no certificate for LDAPS yet: the guide for Active Directory says more, in step 2": &net.OpError{Op: "write", Err: errors.New("broken pipe")},
		"the connection to the device broke off (i/o timeout); try again, and check the device if it happens again":                                                                                                                           &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded},
		"the relay can't reach 192.0.2.1:636 (refused); check that the device is on, that the address and the port are right, and that no firewall is in between": &net.OpError{
			Op: "dial", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 636}, Err: errors.New("refused")},
		"the device did not send a valid answer; check that the address and the port are right": errors.New(`malformed "hunter2"`),
	} {
		if got := ErrorLDAPS(err); got.Error() != want {
			t.Errorf("%v: %v, want %q", err, got, want)
		}
	}
}

func TestThumbprintOfWindows(t *testing.T) {
	const short = "A9993E364706816ABA3E25717850C26C9CD0D89D"
	for pin, want := range map[string]string{
		short: "as the thumbprint that Windows shows", strings.Repeat("ab ", 20): "as the thumbprint that Windows shows",
		short[1:]: "64 digits and letters", short + "00": "64 digits and letters", "paste it here": "64 digits and letters",
	} {
		if _, err := ParsePin(pin); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "besfort fingerprint") || strings.Contains(err.Error(), pin) {
			t.Errorf("%s: %v", pin, err)
		}
	}
	if _, err := ParsePin(strings.Repeat("AB:", 31) + "AB"); err != nil {
		t.Error(err)
	}
}

func TestCertificateFileOfWindows(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file := connectortest.CAFile(t, der) // one that only this person can change
	if err := os.WriteFile(file, der, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Config("", file); err == nil || !strings.Contains(err.Error(), `"certutil -encode OLD.cer NEW.pem"`) {
		t.Errorf("a file that isn't in Base-64: %v", err)
	}
}
