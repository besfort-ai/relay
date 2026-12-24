// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import "time"

// SetLimit is for a test that can't wait for the real limit.
func (c *Client) SetLimit(d time.Duration) { c.limit = d }

// Crashing is a switch whose reading crashes.
func Crashing(name string) *Client { return &Client{name: name, limit: time.Minute} }
