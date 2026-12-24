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

// A service opens its ports to the internet whatever it is called, and also inside a group.
func TestOwnServicesOpenToTheInternet(t *testing.T) {
	const services = `[
		{"name":"Remote","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Range","protocol":"TCP/UDP/SCTP","tcp-portrange":"8000 3300-3400:1024-65535","udp-portrange":"","sctp-portrange":""},
		{"name":"Twice","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389 3380-3390","udp-portrange":"3389","sctp-portrange":""},
		{"name":"Monitor","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"161","sctp-portrange":""},
		{"name":"Shop","protocol":"TCP/UDP/SCTP","tcp-portrange":"8443:3389 33890 3390-5899","udp-portrange":"22","sctp-portrange":"3389"},
		{"name":"Traps","protocol":"TCP/UDP/SCTP","tcp-portrange":"161-162","udp-portrange":"162","sctp-portrange":""},
		{"name":"Browser","protocol":"TCP/UDP/SCTP","tcp-portrange":"1434","udp-portrange":"1512","sctp-portrange":""},
		{"name":"Everything","protocol":"IP","protocol-number":0},
		{"name":"Tunnel","protocol":"IP","protocol-number":47},
		{"name":"Ping","protocol":"ICMP","icmptype":8,"icmpcode":0},
		{"name":"RDP","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Odd","protocol":"TCP/UDP/SCTP","tcp-portrange":"web","udp-portrange":"","sctp-portrange":""},
		{"name":"Proxy","protocol":"ALL"},
		{"name":"Half","protocol":"TCP/UDP/SCTP","tcp-portrange":"443","udp-portrange":"","sctp-portrange":""},
		{"name":"Part","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Datagram","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"3389","sctp-portrange":""},
		{"name":"Directory","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"389","sctp-portrange":""}]`
	const groups = `[
		{"name":"Office","member":[{"name":"Shop"},{"name":"Inner"}]},
		{"name":"Inner","member":[{"name":"Remote"},{"name":"Monitor"}]},
		{"name":"Web","member":[{"name":"Shop"},{"name":"Ping"}]},
		{"name":"Circle","member":[{"name":"Shop"},{"name":"Circle"}]},
		{"name":"Lost","member":[{"name":"Shop"},{"name":"Gone"}]},
		{"name":"Both","member":[{"name":"Gone"},{"name":"Remote"}]}]`
	for _, c := range []struct{ services, found, notChecked string }{
		{"RDP", "RDP", ""},
		{"Remote", "Remote (RDP)", ""},
		{"Range", "Range (MYSQL, RDP)", ""},
		{"Twice", "Twice (RDP)", ""},
		{"Monitor", "Monitor (SNMP)", ""},
		{"Everything", "Everything (ALL)", ""},
		{"Office", "Office (RDP, SNMP)", ""},
		{"Shop,Remote", "Remote (RDP)", ""},
		{"Traps", "Traps (SNMP)", ""},
		{"Browser", "Browser (MS-SQL, WINS)", ""},
		{"Datagram", "Datagram (RDP)", ""},
		{"Directory", "Directory (LDAP)", ""},
		{"Both", "Both (RDP)", "policy 1 (In) with Both"}, // what is known is found, and the rest is said
		{"Remote,Gone", "Remote (RDP)", "policy 1 (In) with Gone"},
		{"Part", "Part (RDP)", "policy 1 (In) with Part"}, // without its SCTP ports, see below
		{"Shop", "", ""},
		{"Tunnel,Ping,Web", "", ""},
		{"Odd", "", "policy 1 (In) with Odd"},
		{"Proxy", "", "policy 1 (In) with Proxy"},
		{"Half", "", "policy 1 (In) with Half"},
		{"Gone,Shop", "", "policy 1 (In) with Gone"},
		{"Lost", "", "policy 1 (In) with Lost"},
		{"Circle", "", "policy 1 (In) with Circle. The relay cannot tell"},
		{"RDP,Remote", "opens RDP to", "policy 1 (In) with Remote. The services could not be read"}, // hidden below
	} {
		conn, m := lab(t, time.Now())
		policy := `[{"policyid":1,"name":"In","status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN-Net"}],
			"schedule":"always","logtraffic":"all","service":[{"name":"` + strings.ReplaceAll(c.services, ",", `"},{"name":"`) + `"}]}]`
		for path, text := range map[string]string{fortigate.PathPolicies: policy, fortigate.PathServices: services, fortigate.PathServiceGroups: groups} {
			var v []any
			if err := json.Unmarshal([]byte(text), &v); err != nil {
				t.Fatal(err)
			}
			if err := m.SetResults(path, v); err != nil {
				t.Fatal(err)
			}
		}
		if c.services == "Half" {
			m.LeaveOut = map[string][]string{fortigate.PathServices: {"tcp-portrange"}}
		}
		if c.services == "Part" {
			m.LeaveOut = map[string][]string{fortigate.PathServices: {"sctp-portrange"}}
		}
		if c.services == "RDP,Remote" {
			m.Hidden = map[string]bool{fortigate.PathServices: true}
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		found, notChecked := "", ""
		for _, f := range r.Findings {
			if f.ID == "FGT-003" {
				found += f.Title
			}
		}
		for _, g := range r.NotChecked {
			if g.ID == "FGT-003" {
				notChecked += g.Reason
			}
		}
		if (c.found == "") != (found == "") || !strings.Contains(found, c.found) || (c.notChecked == "") != (notChecked == "") || !strings.Contains(notChecked, c.notChecked) {
			t.Errorf("%s: found %q, not checked %q", c.services, found, notChecked)
		}
		note := slices.ContainsFunc(r.Notes, func(n string) bool {
			return strings.HasPrefix(n, "The services could not be read") && strings.Contains(n, "The reason: ") && strings.Contains(n, "HTTP 403")
		})
		if note != m.Hidden[fortigate.PathServices] {
			t.Errorf("%s: the notes say why the services could not be read: %t. %q", c.services, note, r.Notes)
		}
	}
}

// With many policies the sentence holds only their numbers.
func TestManyPoliciesWithUnknownServices(t *testing.T) {
	for n, want := range map[int]string{2: "policies 1 (In1) with Gone, Lost, 2 (In2) with Gone, Lost", 6: "policies 1, 2, 3, 4, 5, 6"} {
		conn, m := lab(t, time.Now())
		var policies []json.RawMessage
		for i := 1; i <= n; i++ {
			policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"name":"In%d","status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],
				"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN-Net"}],"service":[{"name":"Gone"},{"name":"Lost"}],"schedule":"always","logtraffic":"all"}`, i, i)))
		}
		if err := m.SetResults(fortigate.PathPolicies, policies); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		reason := ""
		for _, g := range r.NotChecked {
			if g.ID == "FGT-003" {
				reason += g.Reason
			}
		}
		if !strings.Contains(reason, " in "+want+". ") {
			t.Errorf("%d policies: %q, want %q", n, reason, want)
		}
	}
}
