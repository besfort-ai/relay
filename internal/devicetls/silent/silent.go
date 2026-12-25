// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package silent is for tests: a name server that takes every question and never answers.
package silent

import (
	"context"
	"net"
	"testing"
)

// NameServer replaces the name server of this program until the test is over.
func NameServer(t *testing.T) {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	before := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = before; _ = l.Close() })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		// A lookup can go on when the test is over. So it must not read the resolver that is put back then.
		return (&net.Dialer{Resolver: &net.Resolver{}}).DialContext(ctx, "udp", l.LocalAddr().String())
	}}
}
