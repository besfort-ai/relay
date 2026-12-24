// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"net/http"
	"time"
)

// TransportForTest exposes the client's transport.
func TransportForTest(c *Client) http.RoundTripper { return c.http.Transport }

// SetNowForTest sets the connector's clock.
func SetNowForTest(c *Connector, now func() time.Time) { c.now = now }

// SetClientNowForTest sets the client's clock.
func SetClientNowForTest(c *Client, now func() time.Time) { c.now = now }

// ReviewIn is Review for a caller who can stop it.
var ReviewIn = review

// LimitForTest makes the review stop after so many names in groups.
func LimitForTest(in ReviewInput, steps int) ReviewInput {
	in.maxSteps = steps
	return in
}

// LookInsideForTest looks into the lists of the policies and returns how many names it went through.
// Limit is the most names, and zero means the usual limit.
func LookInsideForTest(ctx context.Context, policies []Policy, objects map[string]AddressObject, limit int) int {
	b := newAddressBook(objects, false, limit)
	for _, p := range policies {
		p.lookInside(ctx, b, newAddressBook(nil, true, 0))
	}
	return b.steps
}

// SupportDates is the table of Fortinet's dates.
var SupportDates = supportDates
