// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

// Each version has the fields that newer names for it, and no others.
func TestFieldsOfNewerVersions(t *testing.T) {
	const policy, service, zone = "/api/v2/cmdb/firewall/policy", "/api/v2/cmdb/firewall.service/custom", "/api/v2/cmdb/system/zone"
	fields := func(version, path string) map[string]any {
		var all []map[string]any
		if err := json.Unmarshal(complete(path, version, json.RawMessage(`[{"protocol":"TCP/UDP/SCTP"}]`), nil), &all); err != nil || len(all) != 1 {
			t.Fatal(version, path, err, all)
		}
		return all[0]
	}
	guard := []string{"internet-service-fortiguard", "internet-service-src-fortiguard", "internet-service6-fortiguard", "internet-service6-src-fortiguard"}
	late := append(slices.Clone(guard), "ztna-ems-tag-negate")
	eight := append(slices.Clone(late), "custom-tags", "fabric-object", "fabric-policy", "ztna-destination", "ztna-ems-tag6")
	for version, want := range map[string][]string{
		"": nil, "v7.4.14": nil, "v7.6": nil, "v7.6.0": nil, "v7.6.1": {"ztna-ems-tag-negate"}, "v7.6.3": {"ztna-ems-tag-negate"},
		"v7.6.4": late, "v7.6.8": late, "v7.6.10": late, "v8.0.0": append(slices.Clone(eight), "fabric-object-source", "llm-profile"), "v8.0.1": append(slices.Clone(eight), "ztna-ems-tag6-negate"), "v8.0.3": append(slices.Clone(eight), "ztna-ems-tag6-negate"),
	} {
		got, before := fields(version, policy), fields("v7.4.14", policy)
		maps.DeleteFunc(got, func(f string, _ any) bool { _, ok := before[f]; return ok })
		if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, slices.Sorted(slices.Values(want))) {
			t.Errorf("%q: a policy has the new fields %v, want %v", version, names, want)
		}
		s := fields(version, service)
		_, lite := s["udplite-portrange"]
		newer := strings.HasPrefix(version, "v7.6.") || strings.HasPrefix(version, "v8")
		if lite != newer || (s["protocol"] == "TCP/UDP/UDP-Lite/SCTP") != newer {
			t.Errorf("%q: a service is %v", version, s)
		}
		if _, ok := fields(version, zone)["fabric-object"]; ok != strings.HasPrefix(version, "v8") {
			t.Errorf("%q: a zone with fabric-object: %t", version, ok)
		}
	}
	if from := fields("v8.0.0", policy)["fabric-policy"].(map[string]any); len(from) != 2 || from["from"] != "" || from["to"] != "" {
		t.Errorf("fabric-policy: %v", from)
	}
}

func TestCheckVersion(t *testing.T) {
	for v, ok := range map[string]bool{"7.6.8": true, "v8.0.3": true, "7.4.14": true, "7.6": false, "8": false, "": false, "foo": false, "7.6.x": false, "7.6.8.1": false, "7.6.-1": false} {
		if err := CheckVersion(v); (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
}
