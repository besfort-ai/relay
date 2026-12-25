// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/besfort-ai/relay/pkg/sdk"
)

// Connector holds the configured firewalls and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given firewalls.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("opnsense: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "opnsense" }

// client is the firewall a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return cl, cl.unusable
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured OPNsense firewalls: %s", strings.Join(names, ", "))
}

// Status reads the version and the gateways.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx)
}

// Devices implements [sdk.DeviceLister].
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "OPNsense", Address: cl.host, Check: func(ctx context.Context) (string, error) {
			if cl.unusable != nil {
				return "", cl.unusable
			}
			st, err := cl.version(ctx)
			if err != nil {
				return "", err
			}
			return st.Version, nil
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// PageArgs are the arguments every list has.
type PageArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// Page is a part of a longer list.
type Page[T any] struct {
	Device string   `json:"device"`
	Total  int      `json:"total"`
	Offset int      `json:"offset"`
	Items  []T      `json:"items"`
	More   bool     `json:"more"`
	Notes  []string `json:"notes,omitempty"` // what is not in the list
}

var errNegative = &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}

// page returns the part of a list that was asked for.
func page[T any](ctx context.Context, c *Connector, a PageArgs, read func(*Client) ([]T, []string, error)) (any, error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, errNegative
	}
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	st, err := cl.version(ctx) // an older one could leave something out, or mean something else
	if err != nil {
		return nil, err
	}
	all, notes, err := read(cl)
	if err != nil {
		return nil, err
	}
	if st.Note != "" {
		notes = append([]string{st.Note}, notes...)
	}
	limit := a.Limit
	if limit == 0 {
		limit = 100
	}
	from := min(a.Offset, len(all))
	to := min(from+min(limit, 500), len(all))
	return &Page[T]{Device: cl.name, Total: len(all), Offset: a.Offset, Items: all[from:to], More: to < len(all), Notes: notes}, nil
}

const forOPNsense = "Works for OPNsense. "

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forOPNsense+"Name and version, and the gateways with loss and delay. Status not watched means that OPNsense does not test this gateway. Gateways that are switched off are missing.",
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
		sdk.MustTool("list_interfaces", "List interfaces",
			forOPNsense+"Interfaces with addresses, VLAN and state. default_route marks the one that leads to the internet. more_addresses has further ones, such as virtual addresses that two firewalls share. An interface whose device is gone, such as a network card that was taken out, is missing.",
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *Client) ([]Network, []string, error) {
					all, err := cl.networks(ctx)
					return all, nil, err
				})
			}),
	}
}
