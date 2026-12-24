// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Allowed is the check of everything the relay sends.
var Allowed = allowed

// Limit sets how many bytes the relay reads for one tool call.
func (c *Client) Limit(bytes int) { c.limit = bytes }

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
