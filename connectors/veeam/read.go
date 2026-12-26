// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Status is the backup server itself.
type Status struct {
	Device     string `json:"device"`
	ServerTime string `json:"server_time"`
	TimeZone   string `json:"time_zone,omitempty"`
}

// status reads the clock. Everybody may ask for it, so it says nothing about the rights of the relay's application. That
// the server takes its ID and secret shows in the sign-in before.
func (c *Client) status(ctx context.Context) (*Status, error) {
	var clock struct {
		Time string `json:"serverTime"`
		Zone string `json:"timeZone"`
	}
	if err := c.get(ctx, timePath, &clock); err != nil {
		return nil, err
	}
	// Programs write the year 1 for "never", and without a zone nobody knows which moment it is.
	at, err := time.Parse(time.RFC3339, clock.Time)
	if err != nil || at.Year() <= 1 {
		return nil, c.failed(http.MethodGet, timePath, fmt.Errorf("%w: it has no time", ErrIncomplete))
	}
	return &Status{Device: c.name, ServerTime: at.Format(time.RFC3339), TimeZone: clock.Zone}, nil
}
