// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package devicetls checks the certificate of a device the same way for every connector, and
// says what is wrong with a connection without quoting the device.
package devicetls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// Config trusts only the certificate with this SHA-256 pin, or else those of the authority in
// caFile, or else those the system trusts.
func Config(pin, caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		want, err := ParsePin(pin)
		if err != nil {
			return nil, err
		}
		// The pin replaces CA checks. Go still runs VerifyConnection, which
		// compares the leaf certificate with the pin and fails closed.
		c.InsecureSkipVerify = true //nolint:gosec // replaced by the pin check in VerifyConnection below
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate from device")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(got[:]) != want {
				return &pinError{got: FormatPin(got[:])}
			}
			return nil
		}
		return c, nil
	}
	if caFile != "" {
		pemFile, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemFile) {
			return nil, errors.New("ca_file holds no PEM certificate")
		}
		c.RootCAs = pool
	}
	return c, nil
}

// pinError says that the device showed another certificate than the pinned one.
type pinError struct{ got string }

func (e *pinError) Error() string {
	return fmt.Sprintf("certificate does not match the pinned SHA-256 (got %s)", e.got)
}

// ParsePin normalises a SHA-256 pin written as hex, with or without colons.
func ParsePin(s string) (string, error) {
	p := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(s))
	b, err := hex.DecodeString(p)
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("pin_sha256 must be 64 hex characters (SHA-256 of the certificate)")
	}
	return p, nil
}

// FormatPin prints a SHA-256 sum as colon-separated uppercase hex, the way
// browsers and FortiOS show certificate fingerprints.
func FormatPin(sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

// FetchPin connects to a TLS server and returns the SHA-256 of its leaf
// certificate, for the admin to compare with the FortiGate GUI before pinning.
func FetchPin(ctx context.Context, rawURL string) (string, *x509.Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", nil, errors.New("url must look like https://host[:port]")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // only reads the certificate to show its fingerprint
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", nil, Error(err)
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", nil, errors.New("server sent no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return FormatPin(sum[:]), certs[0], nil
}

// errBrokenAnswer stands for errors in which Go quotes what the device sent.
var (
	errBrokenAnswer      = errors.New("the device did not send a valid HTTPS answer")
	errBrokenCertificate = errors.New("the device's certificate is broken and can't be read; install a new one on the device")
)

// Error keeps errors about the network, which tell the admin what to
// fix. Any other error can quote pieces of the device's answer or certificate,
// so a fixed text takes its place. known names errors of the connector itself, which it returns as they are.
func Error(err error, known ...error) error {
	// Do not echo the URL with a query that might one day hold secrets.
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var network *net.OpError
	var lookup *net.DNSError
	var slow net.Error
	var pin *pinError
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return certificateError(certificate)
	}
	if errors.As(err, &network) {
		return network
	}
	if errors.As(err, &lookup) {
		return lookup
	}
	// Go can put a piece of the answer into its timeout error, so this one is ours.
	if errors.As(err, &slow) && slow.Timeout() {
		return timeoutError{}
	}
	if errors.As(err, &pin) {
		return pin
	}
	for _, k := range slices.Concat(known, []error{io.EOF, io.ErrUnexpectedEOF, context.Canceled, http.ErrSchemeMismatch}) {
		if errors.Is(err, k) {
			return k
		}
	}
	// Go has no type for this one, and its text can quote the certificate.
	if strings.HasPrefix(err.Error(), "tls: failed to parse certificate") {
		return errBrokenCertificate
	}
	return errBrokenAnswer
}

// timeoutError is a net.Error for a device that is too slow.
type timeoutError struct{}

func (timeoutError) Error() string   { return "the device did not answer in time" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// certificateError says why a certificate is refused. It quotes nothing of it:
// at this point nobody knows who sent it.
func certificateError(err error) error {
	var name x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &name):
		return fmt.Errorf("the device's certificate is not made for %s; use an address it is made for, or set pin_sha256", name.Host)
	case errors.As(err, &authority):
		return errors.New("the device's certificate is not signed by an authority this relay trusts; set ca_file or pin_sha256")
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return errors.New("the device's certificate is expired or not valid yet; check it and the clocks")
	}
	return errors.New("the device's certificate is refused; check it on the device, or set pin_sha256")
}
