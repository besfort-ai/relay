// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"io"
	"net/http"
)

// SendForTest sends a request the way the connector does.
func (c *Client) SendForTest(method, url string, body io.Reader) error {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err == nil {
		_ = res.Body.Close()
	}
	return err
}
