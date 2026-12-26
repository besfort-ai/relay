// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"slices"
	"strings"
)

// NoLink is a port without a link. Whether it is free, nobody can see from the switch: a computer can be switched off, and
// a cable can be there without anything on it.
type NoLink struct {
	Name        string  `json:"name"`
	SameName    bool    `json:"another_port_has_this_name,omitempty"`
	Description *string `json:"description,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
	// For is how long at least there has been no link.
	For *uint64 `json:"no_link_for_seconds,omitempty"`
	// HadTraffic says whether anything went through since the counters began.
	HadTraffic   *bool    `json:"had_traffic,omitempty"`
	PortVLAN     *uint64  `json:"port_vlan,omitempty"`
	UntaggedVLAN []uint32 `json:"untagged_vlans,omitzero"`
	TaggedVLAN   []uint32 `json:"tagged_vlans,omitzero"`
	VLANs        []uint32 `json:"vlans,omitzero"`
}

// Links is the answer about all ports of a switch.
type Links struct {
	Page[*NoLink]
	WithLink int `json:"ports_with_link"`
	// Others counts the ports that are neither up nor down, by their state.
	Others        map[string]int `json:"ports_in_another_state,omitempty"`
	UptimeSeconds *uint64        `json:"uptime_seconds,omitempty"`
}

// noState stands for ports of which the switch doesn't tell the state.
const noState = "not told"

// linkFields are what a switch may not offer. The time has its own look, because some switches say 0 for each port.
var linkFields = []field[*Interface]{
	{"type", func(f *Interface) bool { return f.Type != "" }},
	{"enabled", func(f *Interface) bool { return f.Enabled != nil }},
	{"state", func(f *Interface) bool { return f.State != "" }},
	{"no_link_for_seconds", func(f *Interface) bool { return f.StateFor != nil && *f.changed > 0 }},
	{"had_traffic", func(f *Interface) bool { return hadTraffic(f) != nil }},
	{"description", func(f *Interface) bool { return f.Description != nil }},
}

// NoLinks reads the ports without a link. The ones that look least used come first.
func (c *Client) NoLinks(ctx context.Context, offset, limit int) (*Links, error) {
	l := &Links{Page: Page[*NoLink]{Device: c.name}}
	missing, err := c.read(ctx, func(r *reading) error {
		all, err := r.interfaces(false)
		if err != nil {
			return err
		}
		byIndex, named := map[uint32]*Interface{}, map[string]int{}
		for _, f := range all {
			byIndex[f.Index] = f
			named[strings.ToLower(f.Name)]++
		}
		// One without a type can be a socket, too. A group of ports or a VLAN is none.
		ports := slices.DeleteFunc(slices.Clone(all), func(f *Interface) bool { return f.Type != "ethernet" && f.Type != "" })
		noted(r, ports, linkFields)
		timed := !slices.Contains(r.missing, "no_link_for_seconds")
		var down []*Interface
		for _, f := range ports {
			switch state := cmp.Or(f.State, noState); state {
			case "up":
				l.WithLink++
			case "down":
				down = append(down, f)
			default:
				if l.Others == nil {
					l.Others = map[string]int{}
				}
				l.Others[state]++
			}
		}
		slices.SortStableFunc(down, leastUsed)
		var page Page[*Interface]
		page.take(down, offset, limit)
		if err := r.interfaceVLANs(byIndex, page.Items); err != nil {
			return err
		}
		l.Total, l.Offset, l.More, l.Items = page.Total, page.Offset, page.More, []*NoLink{}
		for _, f := range page.Items {
			p := &NoLink{Name: f.Name, SameName: named[strings.ToLower(f.Name)] > 1, Description: f.Description, Enabled: f.Enabled, HadTraffic: hadTraffic(f),
				PortVLAN: f.PortVLAN, UntaggedVLAN: f.UntaggedVLAN, TaggedVLAN: f.TaggedVLAN, VLANs: f.VLANs}
			if timed {
				p.For = f.StateFor
			}
			l.Items = append(l.Items, p)
		}
		up, err := r.Get(sysUpTime)
		if err != nil {
			return err
		}
		if n, known := number(up[0].Value); known {
			n /= 100
			l.UptimeSeconds = &n
		} else {
			r.lacks("uptime_seconds")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	l.NotOffered = missing
	return l, nil
}

// hadTraffic is nil when the switch doesn't tell enough. A 0 in one direction says nothing about the other.
func hadTraffic(f *Interface) *bool {
	some := f.InBytes != nil && *f.InBytes > 0 || f.OutBytes != nil && *f.OutBytes > 0
	if !some && (f.InBytes == nil || f.OutBytes == nil) {
		return nil
	}
	return &some
}

// leastUsed sorts the ports: those that somebody switched off come last, and among the others those without any traffic
// come first, then those without a link for the longest time. What isn't known stands between.
func leastUsed(a, b *Interface) int {
	rank := func(yes *bool) int {
		switch {
		case yes == nil:
			return 1
		case *yes:
			return 2
		}
		return 0
	}
	since := func(f *Interface) uint64 {
		if f.StateFor == nil {
			return 0
		}
		return *f.StateFor
	}
	return cmp.Or(cmp.Compare(rank(b.Enabled), rank(a.Enabled)), cmp.Compare(rank(hadTraffic(a)), rank(hadTraffic(b))), cmp.Compare(since(b), since(a)))
}
