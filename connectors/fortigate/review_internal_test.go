// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import "testing"

func TestCovers(t *testing.T) {
	base := Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"},
		Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Schedule: "always"}
	narrow := Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"},
		Sources: []string{"LAN"}, Destinations: []string{"all"}, Services: []string{"HTTPS"}, Schedule: "always"}
	if !covers(base, narrow) {
		t.Error("all/ALL should cover a narrower policy")
	}
	if covers(narrow, base) {
		t.Error("narrow policy cannot cover a broad one")
	}
	other := narrow
	other.From = []string{"port3"}
	if covers(base, other) {
		t.Error("different interface must not be covered")
	}
	withUser := base
	withUser.Users = []string{"staff"}
	if covers(withUser, narrow) {
		t.Error("a policy limited to users covers nothing for sure")
	}
	disabled := base
	disabled.Enabled = false
	if covers(disabled, narrow) {
		t.Error("disabled policy covers nothing")
	}
	anyIntf := base
	anyIntf.From, anyIntf.To = []string{"any"}, []string{"any"}
	if !covers(anyIntf, other) {
		t.Error("any/any interfaces should cover")
	}
	v6 := narrow
	v6.Sources, v6.Destinations = nil, nil
	v6.Sources6, v6.Destinations6 = []string{"all"}, []string{"all"}
	if covers(base, v6) {
		t.Error("IPv4-only policy must not cover an IPv6 policy")
	}
}

func TestIPMaskToPrefix(t *testing.T) {
	cases := map[string]string{
		"192.168.1.99 255.255.255.0": "192.168.1.99/24",
		"10.0.0.0 255.0.0.0":         "10.0.0.0/8",
		"0.0.0.0 0.0.0.0":            "0.0.0.0/0",
		"10.0.0.1 255.0.255.0":       "10.0.0.1 255.0.255.0",
		"garbage":                    "garbage",
		"":                           "",
	}
	for in, want := range cases {
		if got := ipMaskToPrefix(in); got != want {
			t.Errorf("ipMaskToPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzIPMaskToPrefix(f *testing.F) {
	f.Add("192.168.1.99 255.255.255.0")
	f.Add("::1 ffff::")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ipMaskToPrefix(s)
	})
}

// An interface without an address has 0.0.0.0/0, and only that one is left out.
func TestInterfaceAddress(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0 0.0.0.0": "", "10.0.0.0 0.0.0.0": "10.0.0.0/0", "100.0.0.0 0.0.0.0": "100.0.0.0/0", "192.0.2.1 255.255.255.0": "192.0.2.1/24", "": "",
	} {
		if got := interfaceAddress(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
