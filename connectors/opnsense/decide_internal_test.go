// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"net/netip"
	"testing"

	"github.com/besfort-ai/relay/internal/rules"
)

// When the time is over, each part stops in the middle of its list.
func TestDecideStops(t *testing.T) {
	over, stop := context.WithCancel(t.Context())
	stop()
	lan := Network{Name: "LAN", ID: "lan", Address: "192.0.2.1/24"}
	p := packet{from: netip.MustParseAddr("192.0.2.20"), to: netip.MustParseAddr("203.0.113.2"), port: 443, protocol: "TCP", at: &lan}
	blocks := []Rule{{Enabled: true, Quick: true, Action: "block", Direction: "any", IPVersion: "4", Protocol: "any", Sources: []string{"any"}, Destinations: []string{"any"}}}
	forwards := []NATRule{{Enabled: true, Kind: "forward", IPVersion: "4", Protocol: "any", Sources: []string{"any"}, Outside: []string{"any"}, Inside: "192.0.2.80", LetsIn: byItself}}
	for _, c := range []struct {
		ctx  context.Context
		does bool
	}{{t.Context(), true}, {over, false}} {
		s := &traffic{translator: newTranslator([]Network{lan}, nil), known: map[string]rules.Answer{}, holds: map[string]held{}}
		var d Decision
		s.walk(c.ctx, &d, blocks, p)
		q := p
		f, _ := s.forward(c.ctx, &q, forwards)
		if stops := s.stopsLeaving(c.ctx, blocks, p); (d.Checked == 1) != c.does || (f != nil) != c.does || (stops != "") != c.does {
			t.Errorf("%v: %d rules, forward %v, %q", c.does, d.Checked, f, stops)
		}
	}
}
