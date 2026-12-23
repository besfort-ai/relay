// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortigate is the read-only FortiGate connector. It talks to the
// FortiOS REST API with a read-only API admin token and only ever sends GET
// requests: a guard in the HTTP transport refuses every other method.
package fortigate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"
)

// ErrIncomplete says that a part of a device's answer is missing. What is left
// can look like a short list, so none of it is used.
var ErrIncomplete = errors.New("the answer is not complete")

// maxResponseBytes caps what the relay reads from a FortiGate in one call.
const maxResponseBytes = 32 << 20

// DeviceConfig says how to reach one FortiGate.
type DeviceConfig struct {
	// Name is the device's name in the relay, used by the AI client.
	Name string
	// URL is the base URL, such as https://192.168.1.99 or https://fw.example.lan:8443.
	URL string
	// VDOM is the virtual domain to read. Empty means the token's default.
	VDOM string
	// Token is the REST API admin token. It never leaves the relay.
	Token string
	// CAFile is a PEM file with the CA that signed the FortiGate's certificate.
	CAFile string
	// PinSHA256 is the SHA-256 of the FortiGate's certificate (DER), hex.
	// When set, the certificate must match it exactly; no CA is consulted.
	PinSHA256 string
	// Timeout per request. Zero means 20 seconds.
	Timeout time.Duration
}

// Client is a read-only FortiOS REST API client.
type Client struct {
	name  string
	base  *url.URL
	vdom  string
	token string
	http  *http.Client
}

// ErrNotReadOnly is returned when anything tries a request that is not GET.
var ErrNotReadOnly = errors.New("fortigate: only GET requests are allowed (read-only connector)")

// readOnlyTransport refuses every request that could change the device.
type readOnlyTransport struct{ next http.RoundTripper }

func (t readOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet {
		return nil, ErrNotReadOnly
	}
	return t.next.RoundTrip(r)
}

// NewClient checks the config and builds a client.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("fortigate: device needs a name")
	}
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("fortigate %s: bad url: %w", cfg.Name, err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("fortigate %s: url must start with https://", cfg.Name)
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, fmt.Errorf("fortigate %s: url must be just https://host[:port]", cfg.Name)
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("fortigate %s: no API token", cfg.Name)
	}
	tlsCfg, err := tlsConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("fortigate %s: %w", cfg.Name, err)
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{
		// The FortiGate is on the local network: never send its traffic through a proxy.
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &Client{
		name:  cfg.Name,
		base:  &url.URL{Scheme: u.Scheme, Host: u.Host},
		vdom:  cfg.VDOM,
		token: cfg.Token,
		http: &http.Client{
			Transport: readOnlyTransport{next: tr},
			Timeout:   timeout,
			// Never follow redirects: a redirect could carry the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func tlsConfig(cfg DeviceConfig) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.PinSHA256 != "" {
		want, err := ParsePin(cfg.PinSHA256)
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
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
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
		return "", nil, connectionError(err)
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", nil, errors.New("server sent no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return FormatPin(sum[:]), certs[0], nil
}

// Name is the device's name in the relay.
func (c *Client) Name() string { return c.name }

// envelope is the common wrapper of FortiOS REST API answers.
type envelope struct {
	Status     string          `json:"status"`
	HTTPStatus int             `json:"http_status"`
	Results    json.RawMessage `json:"results"`
	Serial     string          `json:"serial"`
	Version    string          `json:"version"`
	Build      int             `json:"build"`
	VDOM       string          `json:"vdom"`
	// Size is how many entries the FortiGate has. Not every answer has it.
	Size maybeInt `json:"size"`
	// LimitReached is true when the FortiGate has as many entries as its model or
	// license allows. That alone says nothing about this list, see complete.
	LimitReached any `json:"limit_reached"`
}

// APIError is a FortiOS answer that is not a success.
type APIError struct {
	Device string
	Path   string
	Status int
}

func (e *APIError) Error() string {
	hint := ""
	switch e.Status {
	case http.StatusUnauthorized:
		hint = ": token refused; check the API admin, its token and trusted hosts"
	case http.StatusForbidden:
		hint = ": permission denied; the API admin's profile needs read access to this area"
	case http.StatusNotFound, http.StatusBadRequest:
		hint = ": not found on this FortiOS version or VDOM"
	case http.StatusFailedDependency:
		hint = ": the FortiGate does not know this VDOM; check vdom in the settings"
	}
	return fmt.Sprintf("fortigate %s: GET %s returned HTTP %d%s", e.Device, e.Path, e.Status, hint)
}

// errBrokenAnswer stands for errors in which Go quotes what the device sent.
var (
	errBrokenAnswer      = errors.New("the device did not send a valid HTTPS answer")
	errBrokenCertificate = errors.New("the device's certificate is broken and can't be read; install a new one on the device")
)

// connectionError keeps errors about the network, which tell the admin what to
// fix. Any other error can quote pieces of the device's answer or certificate,
// so a fixed text takes its place.
func connectionError(err error) error {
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
	for _, known := range []error{io.EOF, io.ErrUnexpectedEOF, context.Canceled, http.ErrSchemeMismatch, ErrNotReadOnly} {
		if errors.Is(err, known) {
			return known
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

// jsonError says what is wrong with an answer without quoting it: Go's own
// errors hold numbers and characters from the device.
func jsonError(err error) error {
	var wrong *json.UnmarshalTypeError
	switch {
	case errors.As(err, &wrong):
		want := "text"
		switch wrong.Type.Kind() {
		case reflect.Int, reflect.Int64:
			want = "a whole number in the usual range"
		case reflect.Slice:
			want = "a list"
		case reflect.Struct:
			want = "an object"
		}
		if wrong.Field == "" {
			return fmt.Errorf("expected %s", want)
		}
		return fmt.Errorf("field %q: expected %s", wrong.Field, want)
	case errors.Is(err, errNotNumber):
		return errNotNumber
	}
	return errors.New("not valid JSON")
}

// get calls one API path and decodes the envelope. results receives the
// "results" member when non-nil.
func (c *Client) get(ctx context.Context, path string, results any) (*envelope, error) {
	u := *c.base
	u.Path = path
	if c.vdom != "" {
		u.RawQuery = url.Values{"vdom": {c.vdom}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fortigate %s: GET %s: %w", c.name, path, connectionError(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fortigate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, connectionError(err))
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("fortigate %s: GET %s: %w: it is larger than %d MB, the most the relay reads", c.name, path, ErrIncomplete, maxResponseBytes>>20)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{Device: c.name, Path: path, Status: resp.StatusCode}
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		if err.Error() == "unexpected end of JSON input" { // Go has no type for this one
			return nil, fmt.Errorf("fortigate %s: GET %s: %w: it ends in the middle", c.name, path, ErrIncomplete)
		}
		return nil, fmt.Errorf("fortigate %s: GET %s: answer is not FortiOS JSON: %w", c.name, path, jsonError(err))
	}
	if env.Status != "" && env.Status != "success" {
		st := env.HTTPStatus
		if st == 0 {
			st = resp.StatusCode
		}
		return nil, &APIError{Device: c.name, Path: path, Status: st}
	}
	if results != nil {
		if len(env.Results) == 0 || string(env.Results) == "null" {
			return nil, fmt.Errorf("fortigate %s: GET %s: %w: it holds no results", c.name, path, ErrIncomplete)
		}
		wrong := json.Unmarshal(env.Results, results)
		n := 0
		list := reflect.ValueOf(results).Elem()
		if list.Kind() == reflect.Slice {
			n = list.Len()
		}
		if wrong == nil || list.Kind() != reflect.Slice {
			if err := env.complete(path, n); err != nil {
				return nil, fmt.Errorf("fortigate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, err)
			}
		}
		if wrong != nil {
			return nil, fmt.Errorf("fortigate %s: GET %s: unexpected results: %w", c.name, path, jsonError(wrong))
		}
	}
	return &env, nil
}

// complete checks that the n entries that came are all the FortiGate has.
func (e *envelope) complete(path string, n int) error {
	full := e.LimitReached != nil && e.LimitReached != false // anything but a clear no is a yes
	switch size := e.Size.n; {
	case size == nil && full:
		return errors.New("the FortiGate says that it reached its limit, but not how many entries it has")
	case size == nil || *size <= int64(n):
		return nil
	case path == PathInterfaces && !full:
		return nil // interfaces belong to the whole device, so the number can hold those of other VDOMs
	default:
		return fmt.Errorf("the FortiGate has %d entries and sent %d", *size, n)
	}
}
