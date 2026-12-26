// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"context"
	"fmt"
	"strings"

	"github.com/besfort-ai/relay/pkg/sdk"
)

// Connector holds the configured backup servers and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given servers.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("veeam: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "veeam" }

// client is the server a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return cl, cl.unusable
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured backup servers: %s", strings.Join(names, ", "))
}

// Status signs in and reads the clock of the server.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx)
}

// Devices implements [sdk.DeviceLister]. Veeam tells its version only to its administrators, so it is empty.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "Veeam", Address: cl.host, Check: func(ctx context.Context) (string, error) {
			if cl.unusable != nil {
				return "", cl.unusable
			}
			_, err := cl.status(ctx)
			return "", err
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			"Works for Veeam Backup & Replication. Whether the backup server answers and takes the sign-in of the relay, and its clock. "+
				"It says nothing about backups: whether they ran, and whether one can be restored, is not known here. Veeam tells its version only to its administrators, so it is missing, too.",
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
	}
}
