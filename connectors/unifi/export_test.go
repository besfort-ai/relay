// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"io"
	"net/http"
	"time"
)

// SendForTest sends any request the way the relay sends its own.
func (c *Client) SendForTest(method, url string, body io.Reader) error {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return err
	}
	return c.DoForTest(req)
}

// WaysForTest says whether something could send the key to a proxy, and how long the relay waits.
func (c *Client) WaysForTest() (proxy bool, limit time.Duration) {
	return c.http.Transport.(gate).next.(*http.Transport).Proxy != nil, c.http.Timeout
}

// DoForTest sends a request that somebody changed.
func (c *Client) DoForTest(req *http.Request) error {
	req.Header.Set("X-API-KEY", c.key)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}
