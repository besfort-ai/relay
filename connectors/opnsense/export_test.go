// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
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

// LookForTest runs the checks over rules that no firewall sent.
func LookForTest(ctx context.Context, all []Rule, networks []Network, aliases []Alias, contents map[string][]string) (*Report, error) {
	for i := range aliases {
		aliases[i].all = contents[aliases[i].Name]
	}
	r := &Report{}
	return r, r.look(ctx, all, networks, aliases)
}
