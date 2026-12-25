// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/guard"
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

// RuleArgs filter the rules. All filters apply together.
type RuleArgs struct {
	DeviceArg
	Offset    int    `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit     int    `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
	Interface string `json:"interface,omitempty" jsonschema:"Only rules that can be for this interface, by its name, such as LAN. Rules for all interfaces and for groups of interfaces are always included."`
	Automatic bool   `json:"with_automatic,omitempty" jsonschema:"Also the rules that OPNsense makes itself. Default false."`
}

// AliasArgs filter the aliases.
type AliasArgs struct {
	PageArgs
	Name string `json:"name,omitempty" jsonschema:"Only aliases with this text in the name, upper or lower case. A name that the relay hides can't be found."`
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

// OldRules is what OPNsense doesn't tell about rules in the old form.
const OldRules = "Rules in the old form that are switched off are missing here, because OPNsense does not send them. One whose schedule was not active when the rules were last loaded can be missing, too. " +
	"OPNsense does not say when a rule in the old form is only for one VLAN priority."

// Forwards is a way in that no rule shows.
const Forwards = "The relay does not read port forwards. One that is set to Pass lets traffic in without a rule, so it is missing here. Look in OPNsense under Firewall, NAT, Destination NAT."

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
		sdk.MustTool("list_firewall_rules", "List firewall rules",
			forOPNsense+"Rules in the order in which the firewall looks at them: for all or several interfaces first, then for groups, then for one interface. "+
				"A rule with quick decides at once. Without quick, the last rule that fits decides, and only when no rule with quick fits. Traffic that no rule allows is blocked, except through a port forward set to Pass, which is not in this list. "+
				"In sources and destinations, a name such as lan or opt1 is the network of the interface with this id, and lanip its address: list_interfaces has the ids. "+
				"packets can be 5 minutes old. It counts since the rules were last loaded, or longer when OPNsense is set to keep the counters; when it is missing, it is not known. "+
				"Rules in the new form are the saved ones, also with changes that nobody has applied yet. Those in the old form and OPNsense's own can be as they were when the rules were last loaded.",
			sdk.Read, func(ctx context.Context, a RuleArgs) (any, error) {
				return page(ctx, c, PageArgs{a.DeviceArg, a.Offset, a.Limit}, func(cl *Client) ([]Rule, []string, error) {
					all, err := cl.rules(ctx)
					if err != nil {
						return nil, nil, err
					}
					all, note, err := cl.onlyOn(ctx, all, a.Interface, a.Automatic)
					if err != nil {
						return nil, nil, err
					}
					kept, notes := []Rule{}, []string{OldRules, Forwards}
					if note != "" {
						notes = append(notes, note)
					}
					for _, r := range all {
						if a.Automatic || !r.Automatic {
							kept = append(kept, r)
						}
					}
					if n := len(all) - len(kept); n > 0 {
						notes = append(notes, fmt.Sprintf("%d rules that OPNsense makes itself are left out, also those for port forwards. Pass with_automatic to see them.", n))
					}
					return kept, notes, nil
				})
			}),
		sdk.MustTool("list_address_objects", "List address objects",
			forOPNsense+"Aliases: the named lists of addresses, networks or ports that rules use, with their content. "+
				"The type internal is a list that OPNsense fills itself, and external one that a script or another program fills: content is empty then, and addresses_now says how many are in it. "+
				"One whose type begins with url gets its content from a web page. Only the name of that web server is shown, because the rest of the address can hold a password.",
			sdk.Read, func(ctx context.Context, a AliasArgs) (any, error) {
				return page(ctx, c, a.PageArgs, func(cl *Client) ([]Alias, []string, error) {
					all, err := cl.aliases(ctx)
					return slices.DeleteFunc(all, func(al Alias) bool {
						// A hidden name can't be found, because a hit would tell what is in it.
						shown, hidden := guard.Text(ctx, al.Name)
						return a.Name != "" && (hidden != "" || !strings.Contains(strings.ToLower(shown), strings.ToLower(a.Name)))
					}), nil, err
				})
			}),
		sdk.MustTool("list_vpn_tunnels", "List VPN tunnels",
			forOPNsense+"IPsec, OpenVPN and WireGuard connections and whether they work. For IPsec, up means that at least one tunnel for traffic is there, and others of the same connection can still be missing. Status quiet means that WireGuard had no contact for a while, "+
				"which is normal without traffic. Times are those of the clock of the firewall. notes names a kind of VPN that could not be read.",
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *Client) ([]Tunnel, []string, error) { return cl.tunnels(ctx) })
			}),
	}
}
