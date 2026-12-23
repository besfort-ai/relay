// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// policyAnswer is a policy as the FortiGate sends it. all has every field, for the many that
// limit a policy and are rarely set.
type policyAnswer struct {
	rawPolicy
	all map[string]any
}

func (p *policyAnswer) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &p.rawPolicy); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(&p.all)
}

// otherLimits are the fields that make a policy apply to less than its interfaces, addresses,
// services and users say. From Fortinet's command reference for FortiOS 7.4, 7.6 and 8.0.
var otherLimits = []string{
	"from", "internet-service6", "internet-service6-src", "match-vip", "match-vip-only", "reputation-minimum", "reputation-minimum6", "sgt-check", "src-vendor-mac",
	"to", "tos-mask", "vlan-filter", "ztna-destination", "ztna-device-ownership", "ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-ems-tag6", "ztna-geo-tag",
}

// someService stands for internet services that the FortiGate doesn't name.
const someService = "(internet service)"

// limits fills in what else limits the policy.
func (p *policyAnswer) limits(out *Policy) {
	on := func(field string) bool { return p.all[field] == "enable" }
	services := func(kind string) (all []string) {
		if !on(kind) {
			return nil
		}
		for _, end := range []string{"-name", "-custom", "-group", "-custom-group", "-fortiguard"} {
			all = append(all, values(p.all[kind+end])...)
		}
		return append(all, values(p.all[strings.Replace(kind, "internet", "network", 1)+"-dynamic"])...)
	}
	for kind, list := range map[string]*[]string{"internet-service": &out.InternetServices, "internet-service-src": &out.SourceServices} {
		if *list = services(kind); on(kind) && len(*list) == 0 {
			*list = []string{someService}
		}
	}
	for _, field := range otherLimits {
		if field == "match-vip" { // a policy that blocks can leave out traffic to virtual IPs
			if out.Action == "deny" && p.all[field] == "disable" {
				out.OtherLimits = append(out.OtherLimits, "match-vip: disable")
			}
			continue
		}
		v, negate := values(p.all[field]), field+"-negate"
		switch {
		case field == "sgt-check" && on(field):
			v = values(p.all["sgt"])
		case field == "tos-mask" && len(v) > 0: // the mask says which bits of tos count
			tos, _ := p.all["tos"].(string)
			v, negate = []string{tos, "mask " + v[0]}, "tos-negate"
		case strings.HasPrefix(field, "reputation-minimum") && len(v) > 0: // of the source or of the destination
			if s, _ := p.all[strings.Replace(field, "minimum", "direction", 1)].(string); s != "" {
				v = append(v, s)
			}
		case on(field):
			v = services(field)
			if list := map[string]*[]string{"internet-service6-src": &out.from6, "internet-service6": &out.to6}[field]; list != nil {
				if *list = v; len(v) == 0 {
					*list = []string{someService}
				}
			}
		}
		if len(v) > 0 {
			not := ""
			if on(negate) && !strings.HasPrefix(field, "internet-service6") { // those stand under negated
				not = "not "
			}
			out.OtherLimits = append(out.OtherLimits, field+": "+not+strings.Join(v, ", "))
		} else if on(field) {
			out.OtherLimits = append(out.OtherLimits, field)
		}
	}
	if tags := len(values(p.all["ztna-ems-tag"])) + len(values(p.all["ztna-ems-tag-secondary"])) + len(values(p.all["ztna-ems-tag6"])); tags > 1 {
		if s, _ := p.all["ztna-tags-match-logic"].(string); s != "" {
			out.OtherLimits = append(out.OtherLimits, "ztna-tags-match-logic: "+s)
		}
	}
	for _, field := range []string{"srcaddr", "dstaddr", "service", "srcaddr6", "dstaddr6", "internet-service", "internet-service-src", "internet-service6", "internet-service6-src"} {
		if on(field + "-negate") {
			out.Negated, out.negatedLists = true, append(out.negatedLists, field)
		}
	}
	if on("policy-expiry") {
		out.Expires = "(date unknown)"
		if v := values(p.all["policy-expiry-date"]); len(v) > 0 {
			out.Expires = v[0]
		}
	}
}

// values are the names in a list, or the value itself. Nothing for a field that is not set.
func values(v any) []string {
	switch x := v.(type) {
	case []any:
		var all []string
		for _, e := range x {
			if o, ok := e.(map[string]any); ok {
				for _, key := range []string{"name", "id"} {
					if s := fmt.Sprint(o[key]); o[key] != nil && s != "" {
						all = append(all, s)
						break
					}
				}
			}
		}
		return all
	case string, json.Number:
		s := fmt.Sprint(x)
		if slices.Contains([]string{"disable", "enable"}, s) || strings.Trim(s, "0x") == "" { // 0 and 0x00 are not set
			return nil
		}
		return []string{s}
	}
	return nil
}
