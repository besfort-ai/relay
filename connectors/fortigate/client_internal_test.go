// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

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
		{quotingError{timeout: true}, "the device did not answer in time; try again, and check the device if it happens again", true},
		{quotingError{}, "the device did not send a valid answer; check that the address and the port are right", false},
		{errors.New("hunter2"), "the device did not send a valid answer; check that the address and the port are right", false},
		{&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, "the connection to the device broke off (connection reset); try again, and check the device if it happens again", false},
		{&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Name: "fw.example.lan", IsNotFound: true}}, "the name fw.example.lan is not known in the relay's network; check the address, or use the IP address", false},
		{&net.DNSError{Name: "fw.example.lan", IsTimeout: true}, "the name server of the relay's computer could not say where fw.example.lan is; check that name server, or use the IP address", true},
	} {
		for _, err := range []error{c.err, &url.Error{Op: "Get", URL: "https://hunter2", Err: fmt.Errorf("hunter2: %w", c.err)}} {
			got := devicetls.Error(err)
			var network net.Error
			if got.Error() != c.want || (errors.As(got, &network) && network.Timeout()) != c.timeout {
				t.Errorf("devicetls.Error(%v) = %v, want %q, timeout %v", err, got, c.want, c.timeout)
			}
		}
	}
}

// Many questions wait for the second try of a refused key. Only one of them makes it.
func TestOneQuestionTriesTheKeyAgain(t *testing.T) {
	now := time.Now()
	c := &Client{now: func() time.Time { return now }}
	_ = c.failed(&APIError{Status: http.StatusUnauthorized})
	now = now.Add(secondTry)
	if first, second := c.holdBack(), c.holdBack(); first != nil || second == nil {
		t.Errorf("the first question: %v, the second: %v", first, second)
	}
}
