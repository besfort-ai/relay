// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortigate is the read-only FortiGate connector. It talks to the
// FortiOS REST API with a read-only API admin token and only ever sends GET
// requests: a guard in the HTTP transport refuses every other method.
package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/besfort-ai/relay/internal/devicetls"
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
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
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
		return nil, fmt.Errorf("fortigate %s: GET %s: %w", c.name, path, devicetls.Error(err, ErrNotReadOnly))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("fortigate %s: GET %s: %w: %w", c.name, path, ErrIncomplete, devicetls.Error(err, ErrNotReadOnly))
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
	if limited(body) {
		return nil, &RightError{Device: c.name, Path: path}
	}
	if results != nil {
		if len(env.Results) == 0 || string(env.Results) == "null" {
			return nil, fmt.Errorf("fortigate %s: GET %s: %w: it holds no results", c.name, path, ErrIncomplete)
		}
		wrong := json.Unmarshal(env.Results, results)
		n := 1 // one object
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
