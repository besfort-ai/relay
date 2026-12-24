// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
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
