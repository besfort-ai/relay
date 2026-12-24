// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import "fmt"

// Switch returns the values of a made-up switch, with the tables of the RFCs 2863, 3418, 3635,
// 4188, 4363 and 6933. The numbers of its interfaces and of its ports in the bridge differ, as they
// may.
//
// Port 1/1/3 has had no cable for a day, 1/1/4 is switched off, and 1/1/25 leads to another switch
// with the VLANs 10, 20 and 30.
func Switch() Values {
	v := Values{}
	v.Set("1.3.6.1.2.1.1.1.0", "text", "Made-up switch, 25 ports")
	v.Set("1.3.6.1.2.1.1.3.0", "ticks", 100*200_000)
	v.Set("1.3.6.1.2.1.1.5.0", "text", "sw-floor-1")
	v.Set("1.3.6.1.2.1.1.6.0", "text", "Floor 1")
	for column, value := range map[int]Row{5: {Type: "int", Value: 3}, 10: {Type: "text", Value: "4.2.1"}, 11: {Type: "text", Value: "SIM0001"}, 13: {Type: "text", Value: "MS-25"}} {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.47.1.1.1.1.%d.1", column), value.Type.(string), value.Value)
	}
	v.Set("1.3.6.1.2.1.47.1.1.1.1.5.2", "int", 6) // a power supply is no unit

	ports := []struct {
		name, alias    string
		index, bridge  int
		admin, oper    int
		changed, speed int
		errors         int
		vlan           int
	}{
		{"1/1/1", "reception", 101, 1, 1, 1, 5000, 1000, 0, 10},
		{"1/1/2", "", 102, 2, 1, 1, 6000, 1000, 17, 10},
		{"1/1/3", "", 103, 3, 1, 2, 100 * 113_600, 0, 0, 10},
		{"1/1/4", "", 104, 4, 2, 2, 0, 0, 0, 1},
		{"1/1/25", "to sw-core", 125, 25, 1, 1, 4000, 10000, 0, 1},
	}
	for _, p := range ports {
		set := func(column string, kind string, value any) { v.Set(fmt.Sprintf("%s.%d", column, p.index), kind, value) }
		set("1.3.6.1.2.1.2.2.1.2", "text", "Port "+p.name)
		set("1.3.6.1.2.1.2.2.1.3", "int", 6)
		set("1.3.6.1.2.1.2.2.1.7", "int", p.admin)
		set("1.3.6.1.2.1.2.2.1.8", "int", p.oper)
		set("1.3.6.1.2.1.2.2.1.9", "ticks", p.changed)
		for i, column := range []string{"14", "20", "13", "19"} { // each counter has its own number
			n := 0
			if p.errors > 0 {
				n = p.errors + i
			}
			set("1.3.6.1.2.1.2.2.1."+column, "counter", n)
		}
		set("1.3.6.1.2.1.31.1.1.1.1", "text", p.name)
		set("1.3.6.1.2.1.31.1.1.1.6", "counter64", uint64(5_000_000_000_000)+uint64(p.index))
		set("1.3.6.1.2.1.31.1.1.1.10", "counter64", p.index)
		set("1.3.6.1.2.1.31.1.1.1.15", "gauge", p.speed)
		set("1.3.6.1.2.1.31.1.1.1.18", "text", p.alias)
		if p.oper == 1 {
			set("1.3.6.1.2.1.10.7.2.1.19", "int", 3)
		}
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.1.4.1.2.%d", p.bridge), "int", p.index)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.5.1.1.%d", p.bridge), "gauge", p.vlan)
	}

	// The bits of a list of ports: 1 is 80000000, 25 is 00000080.
	for id, vlan := range map[int]struct{ name, all, untagged string }{
		1:  {"default", "10000080", "10000080"}, // 4 and 25
		10: {"office", "e0000080", "e0000000"},  // 1 to 3, and 25 tagged
		20: {"phones", "40000080", "00000000"},  // 2 and 25 tagged
		30: {"guests", "00000080", "00000000"},  // only 25
	} {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.4.0.%d", id), "hex", vlan.all)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.5.0.%d", id), "hex", vlan.untagged)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.3.1.1.%d", id), "text", vlan.name)
	}

	return v
}
