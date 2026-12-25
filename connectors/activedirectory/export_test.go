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

// LimitUnseen sets how many members that no search finds the relay reads for one tool call.
func (c *Client) LimitUnseen(n int) { c.unseen = n }

// LimitInGroups sets how many members in all lists of groups the relay reads for one tool call.
func (c *Client) LimitInGroups(n int) { c.inGroups = n }

// The limits for the length of values, and from how many objects on a call waits for room.
const (
	MaxName, MaxDN, MaxValue, MaxPath = maxName, maxDN, maxValue, maxPath
	ManyObjects                       = manyObjects
)

// TooLong is the check of each object for values that are too long.
var TooLong = tooLong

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

// SortByPlace sorts things that all have the same name.
func SortByPlace(ctx context.Context, all []string, place func(string) string) {
	sortShown(ctx, all, func(string) string { return "Twin" }, place)
}

// Found reports whether somebody may see an object with these texts, when the domain controller found it.
func Found(ctx context.Context, same bool, text string, texts ...string) bool {
	if same {
		return found(ctx, being(text), false, texts...)
	}
	return found(ctx, having(text), false, texts...)
}
