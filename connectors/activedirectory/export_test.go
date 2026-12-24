// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"net"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// WellFormed counts the parts of a message behind its header.
var WellFormed = wellFormed

// SignedIn is the gate after the sign-in.
func SignedIn(conn net.Conn, limit int) net.Conn {
	g := &gate{Conn: conn, limit: limit}
	g.signedIn.Store(true)
	return g
}

// SetNowForTest sets the connector's clock.
func SetNowForTest(c *Connector, now time.Time) { c.now = func() time.Time { return now } }

// Allowed is the check of everything the relay sends.
var Allowed = allowed

// Limit sets how many bytes the relay reads for one tool call.
func (c *Client) Limit(bytes int) { c.limit = bytes }

// LimitObjects sets how many objects the relay reads for one tool call.
func (c *Client) LimitObjects(n int) { c.objects = n }

// LimitGroups sets how many groups inside a group the relay follows.
func (c *Client) LimitGroups(n int) { c.groups = n }

// Limits are the numbers of bytes and objects that the relay reads for one tool call.
func (c *Client) Limits() (bytes, objects int) { return c.limit, c.objects }

// SecondTry is how long the relay waits before it tries a refused account again.
const SecondTry = secondTry

// Clock sets where the client gets the time.
func (c *Client) Clock(now func() time.Time) { c.now = now }

// Try signs in and does what no tool does.
func (c *Client) Try(ctx context.Context, do func(*ldap.Conn) error) error {
	s, end, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer end()
	if err := do(s.ldap); err != nil {
		return s.failed("try", err)
	}
	return nil
}
