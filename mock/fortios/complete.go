// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"bytes"
	"encoding/json"
	"maps"
)

// defaults are the fields a FortiGate 7.4.14 sends with every entry, set or not, as far as the
// relay reads them. The values are FortiOS's own defaults.
var defaults = map[string]string{
	"/api/v2/cmdb/firewall/policy": `{"name":"","status":"enable","action":"deny","srcintf":[],"dstintf":[],"srcaddr":[],"dstaddr":[],"srcaddr6":[],"dstaddr6":[],
		"internet-service":"disable","internet-service-src":"disable","internet-service6":"disable","internet-service6-src":"disable","service":[],"users":[],"groups":[],"fsso-groups":[],
		"schedule":"","nat":"disable","logtraffic":"utm","utm-status":"disable","profile-type":"single","profile-group":"","av-profile":"","webfilter-profile":"","ips-sensor":"",
		"application-list":"","ssl-ssh-profile":"no-inspection","inspection-mode":"flow","srcaddr-negate":"disable","dstaddr-negate":"disable","service-negate":"disable",
		"match-vip":"enable","match-vip-only":"disable","policy-expiry":"disable","sgt-check":"disable","tos-mask":"0x00","reputation-minimum":0,"vlan-filter":"",
		"nat46":"disable","nat64":"disable","reputation-minimum6":0,"src-vendor-mac":[],"srcaddr6-negate":"disable","dstaddr6-negate":"disable",
		"internet-service-negate":"disable","internet-service-src-negate":"disable","internet-service6-negate":"disable","internet-service6-src-negate":"disable",
		"ztna-status":"disable","ztna-ems-tag":[],"ztna-ems-tag-secondary":[],"ztna-geo-tag":[],"ztna-device-ownership":"disable","comments":""}`,
	"/api/v2/cmdb/firewall.service/custom": `{"tcp-portrange":"","udp-portrange":"","sctp-portrange":""}`,
	"/api/v2/cmdb/system/interface":        `{"vdom":"root","alias":"","type":"vlan","role":"undefined","status":"up","mode":"static","ip":"0.0.0.0 0.0.0.0","allowaccess":"","description":"","secondary-IP":"disable","secondaryip":[],"ipv6":{"ip6-allowaccess":""}}`,
}

// complete adds what is missing in the entries, and then leaves out the fields of leaveOut.
// Anything that is no list of objects stays as it is.
func complete(path string, raw json.RawMessage, leaveOut []string) json.RawMessage {
	base := map[string]any{}
	if d := defaults[path]; d != "" {
		_ = json.Unmarshal([]byte(d), &base)
	}
	var entries []map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(base)+len(leaveOut) == 0 || dec.Decode(&entries) != nil || entries == nil {
		return raw
	}
	for i, e := range entries {
		if e == nil {
			return raw
		}
		entries[i] = maps.Clone(base)
		maps.Copy(entries[i], e)
		for _, f := range leaveOut {
			delete(entries[i], f)
		}
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return raw
	}
	return b
}
