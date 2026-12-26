// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// ConnectedClient is somebody or something in the network now.
type ConnectedClient struct {
	Name        string     `json:"name"`
	Site        string     `json:"site,omitempty"`
	Connection  string     `json:"connection"` // wired, wireless, vpn or teleport
	Address     string     `json:"address,omitempty"`
	MAC         string     `json:"mac_address,omitempty"`
	ConnectedTo string     `json:"connected_to,omitempty"`           // name of the switch or access point
	NotKnown    bool       `json:"connected_to_not_known,omitempty"` // UniFi names a device that is not in its list
	Guest       bool       `json:"guest,omitempty"`
	Since       *time.Time `json:"connected_since,omitempty"`
}

type clientRow struct {
	ID      string  `json:"id"`
	Name    *string `json:"name"`
	Type    string  `json:"type"`
	Address string  `json:"ipAddress"`
	MAC     string  `json:"macAddress"`
	Uplink  string  `json:"uplinkDeviceId"`
	Access  struct {
		Type string `json:"type"`
	} `json:"access"`
	Since *time.Time `json:"connectedAt"`
}

func (r clientRow) id() string {
	if r.Name == nil || r.Type == "" {
		return ""
	}
	return r.ID
}

func (c *session) connected(ctx context.Context, name string) ([]ConnectedClient, error) {
	return each(ctx, c, name, "clients", func(s site, shown string, all []clientRow) (out []ConnectedClient, _ error) {
		var devices []deviceRow
		if slices.ContainsFunc(all, func(r clientRow) bool { return r.Uplink != "" }) {
			var err error
			if devices, err = list[deviceRow](ctx, c, "sites/"+s.ID+"/devices"); err != nil {
				return nil, err
			}
		}
		names, same := map[string]string{}, map[string]int{}
		for _, d := range devices {
			same[*d.Name]++
		}
		for _, d := range devices {
			if names[d.ID] = *d.Name; same[*d.Name] > 1 || *d.Name == "" { // the name alone doesn't say which one it is
				names[d.ID] = strings.TrimSpace(fmt.Sprintf("%s (%s)", *d.Name, cmp.Or(d.MAC, d.Address, "address "+unknown)))
			}
		}
		for _, r := range all {
			to, found := names[r.Uplink]
			out = append(out, ConnectedClient{Name: *r.Name, Site: shown, Connection: words(r.Type), Address: r.Address, MAC: r.MAC, ConnectedTo: to,
				NotKnown: r.Uplink != "" && !found, Guest: r.Access.Type == "GUEST", Since: r.Since})
		}
		return out, nil
	})
}

// ClientArgs filter the connected clients.
type ClientArgs struct {
	PageArgs
	Search string `json:"search,omitempty" jsonschema:"Only clients with this text in the name, the IP address, the MAC address or the name of the switch or access point, upper or lower case. A name that the relay hides can't be found."`
}

// has reports whether one of the texts holds what somebody looks for. A text that the relay hides holds nothing.
func has(ctx context.Context, search string, texts ...string) bool {
	return slices.ContainsFunc(texts, func(t string) bool {
		shown, hidden := guard.Text(ctx, t)
		return hidden == "" && strings.Contains(strings.ToLower(shown), strings.ToLower(search))
	})
}

func (c *Connector) clientsTool() *sdk.Tool {
	return sdk.MustTool("list_connected_clients", "List connected clients",
		forUniFi+"Computers, phones and other things that are connected now, by cable, by WiFi or over a VPN. connected_to is the switch or access point; UniFi doesn't say here which port. "+
			"guest: a visitor in the guest network. One that is switched off or away is missing, and one behind a switch of another maker can be missing. The name can be one that the thing gave itself."+siteHint,
		sdk.Read, func(ctx context.Context, a ClientArgs) (any, error) {
			maybe := 0
			out, err := page(ctx, c, a.PageArgs, func(cl *session) ([]ConnectedClient, error) {
				all, err := cl.connected(ctx, a.Site)
				return slices.DeleteFunc(all, func(one ConnectedClient) bool {
					no := a.Search != "" && !has(ctx, a.Search, one.Name, one.Address, one.MAC, one.ConnectedTo)
					if no && one.NotKnown {
						maybe++
					}
					return no
				}), err
			})
			if err != nil {
				return nil, err
			}
			if maybe > 0 {
				out.Notes = append(out.Notes, fmt.Sprintf("Clients that don't fit, and where UniFi doesn't say the name of the switch or access point: %d. If you looked for one of those, they can be behind it.", maybe))
			}
			return out, nil
		})
}
