// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/internal/devicetls"
)

type quotingError struct{ timeout bool }

func (quotingError) Error() string   { return `malformed answer "hunter2"` }
func (e quotingError) Timeout() bool { return e.timeout }
func (quotingError) Temporary() bool { return false }

// Only errors that can't hold text from the device are passed on.
func TestConnectionError(t *testing.T) {
	for _, c := range []struct {
		err     error
		want    string
		timeout bool
	}{
		{quotingError{timeout: true}, "the device did not answer in time", true},
		{quotingError{}, "the device did not send a valid HTTPS answer", false},
		{errors.New("hunter2"), "the device did not send a valid HTTPS answer", false},
		{&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, "dial tcp: connection refused", false},
		{&net.DNSError{Err: "no such host", Name: "fw.example.lan"}, "lookup fw.example.lan: no such host", false},
	} {
		for _, err := range []error{c.err, &url.Error{Op: "Get", URL: "https://hunter2", Err: fmt.Errorf("hunter2: %w", c.err)}} {
			got := devicetls.Error(err)
			var network net.Error
			if got.Error() != c.want || strings.Contains(got.Error(), "hunter2") || (errors.As(got, &network) && network.Timeout()) != c.timeout {
				t.Errorf("devicetls.Error(%v) = %v, want %q, timeout %v", err, got, c.want, c.timeout)
			}
		}
	}
}
