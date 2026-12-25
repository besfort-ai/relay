// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// The names of the ports decide whether two switches are connected here. When there is nothing to compare,
// it is only sure when each hears the other one on one port.
func TestConnected(t *testing.T) {
	names := func(all ...string) map[string]bool {
		m := map[string]bool{}
		for _, n := range all {
			m[n] = true
		}
		return m
	}
	for what, q := range map[string]struct {
		list  []cable
		on    int
		there *cables
		want  bool
	}{
		"the other one doesn't hear it":        {[]cable{{"1", "25"}}, 1, nil, false},
		"it hears the name of the other port":  {[]cable{{"x", "25"}}, 2, &cables{2, names("25"), names("y")}, true},
		"the other one hears its name":         {[]cable{{"1", "x"}}, 2, &cables{2, names("y"), names("1")}, true},
		"the second one on this port":          {[]cable{{"1", "3"}, {"1", "25"}}, 2, &cables{2, names("25"), names("y")}, true},
		"it hears another name":                {[]cable{{"", "x"}}, 1, &cables{1, names("25"), names("")}, false},
		"the other one hears another name":     {[]cable{{"1", ""}}, 1, &cables{1, names(""), names("x")}, false},
		"no names at all":                      {[]cable{{"", ""}}, 1, &cables{1, names(""), names("")}, true},
		"no names, and it hears it twice":      {[]cable{{"", ""}}, 2, &cables{1, names(""), names("")}, false},
		"no names, and two ports on the other": {[]cable{{"", ""}}, 1, &cables{2, names(""), names("")}, false},
		"the other one has no names":           {[]cable{{"1", "25"}}, 1, &cables{1, names(""), names("")}, true},
	} {
		if got := connected(q.list, q.on, q.there); got != q.want {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// Without time for sorting, all ports stay in the answer.
func TestSortWithoutTime(t *testing.T) {
	for _, late := range []bool{false, true} {
		ctx, stop := context.WithCancel(t.Context())
		if late {
			stop()
		}
		cableTo := func(self chassis, mine, theirs string) map[chassis]map[portKey][]cable {
			return map[chassis]map[portKey][]cable{self: {{index: 25}: {{mine, theirs}}}}
		}
		floor, core := &seen{name: "floor", self: chassis{4, "floor"}}, &seen{name: "core", self: chassis{4, "core"}}
		floor.ports, floor.hears = []*FoundPort{{Device: "floor", Port: "1", VLANs: []uint32{10}, key: portKey{index: 1}}}, cableTo(core.self, "f25", "c25")
		core.ports, core.hears = []*FoundPort{{Device: "core", Port: "25", VLANs: []uint32{10}, key: portKey{index: 25}}}, cableTo(floor.self, "c25", "f25")
		f := &Found{}
		f.sort(ctx, []*seen{core, floor})
		stop()
		if left := len(f.Between); late && left != 0 || !late && left != 1 || len(f.Ports)+left != 2 {
			t.Errorf("late %v: %d ports, %d on the way", late, len(f.Ports), left)
		}
	}
}

// When the names of neighbors are gone and the answer is short enough, no port has to go. One switch has more
// than its part of the answer here.
func TestFitWithoutNames(t *testing.T) {
	f := &Found{Asked: 10}
	for i := range 50 {
		p := &FoundPort{Device: "large", Port: strconv.Itoa(i)}
		if i == 0 {
			p.Neighbors = []string{strings.Repeat("x", 20_000)}
		}
		f.Ports = append(f.Ports, p)
	}
	if err := f.fit(20_000); err != nil || len(f.Ports) != 50 || f.NotRead != nil || f.Ports[0].Neighbors != nil || f.Ports[0].MoreNeighbors != 1 {
		t.Errorf("%v: %d ports, %+v, %+v", err, len(f.Ports), f.NotRead, f.Ports[0])
	}
	if err := f.fit(2_000); err != nil || len(f.Ports) == 50 || len(f.NotRead) != 1 {
		t.Errorf("too long also without names: %v: %d ports, %+v", err, len(f.Ports), f.NotRead)
	}
}
