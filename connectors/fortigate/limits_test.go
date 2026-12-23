// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/fortigate"
)

// Two policies let everything through. The first one has one more field, the second one stands
// behind it. What the first one says decides which findings are right.
func TestLimitedPolicy(t *testing.T) {
	const noSource = `"srcaddr":[],`
	for _, x := range []struct {
		name, first, second string // more fields of the two
		findings            string // about policy 1, and whether policy 2 is hidden
		gaps                string
		shows               string // in the list of policies
	}{
		{"nothing more", ``, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"what a FortiGate sends for an ordinary policy", `"tos":"0x00","tos-mask":"0x00","sgt-check":"disable","reputation-minimum":0,"match-vip":"disable","ztna-status":"disable","ztna-ems-tag":[],"vlan-filter":"","internet-service-src":"disable","policy-expiry":"disable","policy-expiry-date":"0000-00-00 00:00:00"`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"a group of the directory", `"fsso-groups":[{"name":"CN=IT"}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"users":["CN=IT"]`},
		{"a tag", `"ztna-status":"enable","ztna-ems-tag":[{"name":"clean"},{"name":"managed"}],"ztna-tags-match-logic":"and"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-ems-tag: clean, managed","ztna-tags-match-logic: and"]`},
		{"a vendor by number", `"src-vendor-mac":[{"id":7}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["src-vendor-mac: 7"]`},
		{"a switch without a value", `"sgt-check":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["sgt-check"]`},
		{"a tag in the packet", `"sgt-check":"enable","sgt":[{"id":5},{"id":6}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["sgt-check: 5, 6"]`},
		{"everything without a tag", `"ztna-ems-tag":[{"name":"managed"}],"ztna-ems-tag-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-ems-tag: not managed"]`},
		{"not this mark", `"tos":"0x10","tos-mask":"0xff","tos-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["tos-mask: not 0x10, mask 0xff"]`},
		{"a destination of zero trust", `"ztna-destination":[{"name":"wiki"}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-destination: wiki"]`},
		{"names from a connector", noSource + `"internet-service-src":"enable","network-service-src-dynamic":[{"name":"cloud"}]`, ``, "FGT-001 2", "", `"source_internet_services":["cloud"]`},
		{"IPv6 from everywhere, IPv4 from an internet service", noSource + `"internet-service-src":"enable","srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2", "", ""},
		{"IPv6 to everywhere, IPv4 to an internet service", `"dstaddr":[],"internet-service":"enable","srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2", "", ""},
		{"IPv4 from everywhere, IPv6 from an internet service", `"internet-service6-src":"enable","dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", `"other_limits":["internet-service6-src"]`},
		{"IPv6 from an internet service only", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"internet-service6-src":"enable"`, ``, "FGT-001 2", "", `"other_limits":["internet-service6-src"]`},
		{"IPv6 to an internet service only", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"internet-service6":"enable"`, ``, "FGT-001 2", "", `"other_limits":["internet-service6"]`},
		{"addresses to that don't count", `"internet-service":"enable"`, ``, "FGT-001 2", "", ""},
		{"a device of the fabric", `"from":"branch"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["from: branch"]`},
		{"IPv4 from everywhere, IPv6 from one network", `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"IPv6 from everywhere with a tag", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"ztna-ems-tag6":[{"name":"clean"}]`, ``, "FGT-001 2", "FGT-001", ""},
		{"RDP over IPv6 from the internet", noSource + `"internet-service-src":"enable","srcaddr6":[{"name":"all"}],"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2, FGT-003 1", "", ""},
		{"an end", `"policy-expiry":"enable","policy-expiry-date":"2027-01-31 00:00:00"`, ``, "FGT-001 1, FGT-001 2", "FGT-006", `"expires":"2027-01-31 00:00:00"`},
		{"blocks, but not for virtual IPs", `"action":"deny","match-vip":"disable"`, ``, "FGT-001 2", "FGT-006", `"other_limits":["match-vip: disable"]`},
		{"blocks", `"action":"deny","match-vip":"enable"`, ``, "FGT-001 2, FGT-006 2", "", ""},
		{"not from these addresses", `"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, `"srcaddr":[{"name":"DMZ"}]`, "", "FGT-001, FGT-006", `"negated":true`},
		{"IPv4 from everywhere, not from these IPv6 addresses", `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}],"srcaddr6-negate":"enable"`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", `"negated":true`},
		{"no service at all", `"service":[{"name":"ALL"},{"name":"DNS"}],"service-negate":"enable"`, ``, "FGT-001 2", "", `"negated":true`},
		{"the same internet service twice", noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, "", "FGT-006", ""},
		{"negated addresses behind everything", ``, `"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, "FGT-001 1, FGT-006 2", "", ""},
		{"a minimum reputation", `"reputation-minimum":3,"reputation-direction":"source"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["reputation-minimum: 3, source"]`},
		{"two lists of internet services", noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}],"internet-service-src-custom-group":[{"name":"own"}]`,
			noSource + `"internet-service-src":"enable","internet-service-src-fortiguard":[{"name":"Botnet"}]`, "", "", `"source_internet_services":["Tor","own"]`},
		{"an internet service behind everything", ``, noSource + `"internet-service-src":"enable"`, "FGT-001 1, FGT-006 2", "", ""},
		{"an internet service behind one network", `"srcaddr":[{"name":"LAN"}]`, noSource + `"internet-service-src":"enable"`, "", "", ""},
		{"addresses that don't count", `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, ``, "FGT-001 2", "", ""},
		{"the same, from the internet", `"internet-service-src":"enable","srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2", "", ""},
		{"every service but one, from the internet", `"srcintf":[{"name":"port1"}],"service":[{"name":"DNS"}],"service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003", `"negated":true`},
		{"from everywhere but one network, from the internet", `"srcintf":[{"name":"port1"}],"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003", ""},
		{"RDP from everywhere but one country", `"srcintf":[{"name":"port1"}],"srcaddr":[{"name":"XY"}],"srcaddr-negate":"enable","service":[{"name":"RDP"}]`, ``, "FGT-001 2", "FGT-003", ""},
		{"to everywhere but one network", `"dstaddr":[{"name":"LAN"}],"dstaddr-negate":"enable"`, ``, "FGT-001 2", "FGT-001", ""},
		{"to everywhere but an internet service", `"srcintf":[{"name":"port1"}],"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Tor"}],"internet-service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003", ""},
		{"from everywhere but one network, over IPv6", noSource + `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}],"srcaddr6-negate":"enable"`, ``, "FGT-001 2", "FGT-001", ""},
		{"web from one network but not to another", `"srcaddr":[{"name":"LAN"}],"dstaddr":[{"name":"DMZ"}],"dstaddr-negate":"enable"`, ``, "FGT-001 2", "", ""},
		{"every service but this, from the internet", `"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}],"service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003", ""},
		{"not from anywhere", `"srcaddr-negate":"enable"`, ``, "FGT-001 2", "", `"negated":true`},
		{"a tag, from the internet", `"ztna-geo-tag":[{"name":"CH"}],"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2", "FGT-003", ""},
		{"an internet service for IPv6 behind everything in IPv4", ``, `"dstaddr":[],"srcaddr6":[{"name":"all"}],"internet-service6":"enable","internet-service6-name":[{"name":"Mail"}]`, "FGT-001 1", "", ""},
	} {
		conn, m := lab(t, time.Now())
		policy := func(id int, more string) json.RawMessage {
			all := map[string]any{}
			for _, s := range []string{`{"status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"schedule":"always","logtraffic":"all"}`,
				fmt.Sprintf(`{%s}`, strings.TrimSuffix(more, ",")), fmt.Sprintf(`{"policyid":%d}`, id)} {
				if err := json.Unmarshal([]byte(s), &all); err != nil {
					t.Fatal(x.name, err)
				}
			}
			b, _ := json.Marshal(all)
			return b
		}
		if err := m.SetResults(fortigate.PathPolicies, []json.RawMessage{policy(1, x.first), policy(2, x.second)}); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		policies, err := d.Policies(t.Context())
		if err != nil {
			t.Fatal(x.name, err)
		}
		if b, _ := json.Marshal(policies[0]); !strings.Contains(string(b), x.shows) || x.shows == "" && x.gaps == "" && strings.Contains(string(b), "limits") {
			t.Errorf("%s: the list says %s", x.name, b)
		}
		r := fortigate.Review(fortigate.ReviewInput{Policies: policies, Interfaces: []fortigate.Interface{{Name: "port1", Role: "wan"}}, Hits: []fortigate.PolicyHits{}})
		var found, gaps []string
		for _, f := range r.Findings {
			found = append(found, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
		}
		for _, g := range r.NotChecked {
			if strings.Contains(g.Reason, "Not judged: policy 1.") || strings.Contains(g.Reason, "Not judged: whether policy 1 hides") {
				gaps = append(gaps, g.ID)
			}
		}
		slices.Sort(found)
		if strings.Join(found, ", ") != x.findings || strings.Join(gaps, ", ") != x.gaps {
			t.Errorf("%s: found %q, not judged %q", x.name, found, gaps)
		}
	}
}

// A policy that another one hides is no question any more, and a check can have two reasons.
func TestReasonsNotToJudge(t *testing.T) {
	open := fortigate.Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}}
	limited, last := open, open
	limited.ID, limited.OtherLimits, open.ID, last.ID, last.Action = 1, []string{"vlan-filter: 1-5"}, 2, 3, "deny"
	reasons := func(policies ...fortigate.Policy) map[string]string {
		r := fortigate.Review(fortigate.ReviewInput{Policies: policies, Interfaces: []fortigate.Interface{{Name: "port1", Role: "wan"}}, ZonesUnread: true})
		out := map[string]string{}
		for _, g := range r.NotChecked {
			out[g.ID] = g.Reason
		}
		return out
	}
	web, webLast := limited, last // both would hide the last one, and the open one does it for sure
	web.Services, webLast.Services = []string{"HTTPS"}, []string{"HTTPS"}
	if got := reasons(web, open, webLast)["FGT-006"]; got != "" {
		t.Errorf("the last one is hidden for sure, but: %s", got)
	}
	var many []fortigate.Policy
	for i := range 8 {
		limited.ID, limited.Name = i+1, "Guests"
		many = append(many, limited)
	}
	if got := reasons(many...)["FGT-002"]; !strings.Contains(got, "policies 1, 2, 3, 4, 5, 6, 7, 8.") {
		t.Errorf("not every policy is named: %s", got)
	}
	limited.ID, limited.Name = 1, ""
	got := reasons(limited, last)
	if !strings.Contains(got["FGT-006"], "whether policy 1 hides") {
		t.Errorf("nothing says that the last one may be hidden: %v", got)
	}
	if r := got["FGT-002"]; !strings.Contains(r, "could not be read") || !strings.Contains(r, "Not judged: policy 1.") {
		t.Errorf("one of the two reasons is missing: %s", r)
	}
}
