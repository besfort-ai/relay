// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// interfacePage is the answer of list_interfaces.
type interfacePage struct {
	ZonesNote string `json:"zones_note,omitempty"` // what is not known about the zones
	*Page[Interface]
}

// interfacesInZones reads a page of the interfaces, each with the zones it is in. Rules name a
// zone in place of its interfaces. Without the zones the interfaces still come, with a note.
func (c *Client) interfacesInZones(ctx context.Context, offset, limit int) (*interfacePage, error) {
	all, err := c.Interfaces(ctx)
	if err != nil {
		return nil, err
	}
	p, err := notedPage(c, all, offset, limit)
	if err != nil {
		return nil, err
	}
	zones, vdom, zerr := c.zonesIn(ctx)
	var sdwan map[string][]string
	serr := zerr
	var slow interface{ Timeout() bool }
	if !errors.As(zerr, &slow) || !slow.Timeout() { // else the next question would take as long again
		var other string
		sdwan, other, serr = c.sdwanZonesIn(ctx)
		vdom = cmp.Or(vdom, other)
	}
	if ctx.Err() != nil && (zerr != nil || serr != nil) {
		return nil, cmp.Or(zerr, serr) // the caller stopped, so nothing is wrong with the zones
	}
	in := map[string][]string{} // the zones of each interface
	partly := false             // the FortiGate left out a name
	for _, list := range []map[string][]string{zones, sdwan} {
		for _, zone := range slices.Sorted(maps.Keys(list)) {
			for _, name := range list[zone] {
				if zone == "" || name == "" {
					partly = true
				} else if !slices.Contains(in[name], zone) {
					in[name] = append(in[name], zone)
				}
			}
		}
	}
	for i := range p.Items {
		p.Items[i].Zones = in[p.Items[i].Name]
	}
	var notes []string
	if zerr != nil || serr != nil {
		notes = append(notes, fmt.Sprintf("The %s could not be read, so an interface can be in one that is not named here. The reason: %s.", unreadZones(zerr, serr), zonesReason(zerr, serr)))
	}
	if partly {
		notes = append(notes, "The FortiGate left out the name of a zone or of an interface in one, so an interface can be in a zone that is not named here.")
	}
	// The interfaces can be those of the whole device, the zones are always from one VDOM.
	if (zerr == nil || serr == nil) && slices.ContainsFunc(all, func(i Interface) bool { return i.VDOM != "" && i.VDOM != vdom }) {
		notes = append(notes, "The zones are only from the VDOM that the relay reads. An interface that names another vdom can be in a zone that is not named here.")
	}
	return &interfacePage{strings.Join(notes, " "), p}, nil
}

// unreadZones says which of the two kinds of zones could not be read.
func unreadZones(zones, sdwan error) string {
	switch {
	case zones == nil:
		return "SD-WAN zones"
	case sdwan == nil:
		return "zones outside SD-WAN"
	}
	return "zones"
}
