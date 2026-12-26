// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/connectors/opnsense"
)

// Somebody can ask for one kind of finding.
func TestReviewOneCheck(t *testing.T) {
	t.Parallel()
	_, conn, _, _ := start(t, 0, nil)
	ask := func(args string) (r opnsense.Report) {
		t.Helper()
		text, err := call(t, conn, "review_firewall", args)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	whole, total, gaps := ask(`{}`), 0, 0
	for _, c := range opnsense.Checks.Checks {
		one := ask(`{"check":"` + c.ID + `"}`)
		total, gaps = total+one.Total, gaps+len(one.NotChecked)
		if one.Total != whole.CountsByID[c.ID] || one.Total != len(one.Findings) || !maps.Equal(one.Counts, whole.Counts) || len(one.Checks) != 1 || one.Checks[0].ID != c.ID {
			t.Errorf("%s: %+v", c.ID, one)
		}
		for _, f := range one.Findings {
			if f.ID != c.ID {
				t.Errorf("%s: a finding of %s", c.ID, f.ID)
			}
		}
		for _, g := range one.NotChecked {
			if g.ID != c.ID {
				t.Errorf("%s: a gap of %s", c.ID, g.ID)
			}
		}
	}
	if total != whole.Total || total == 0 || gaps != len(whole.NotChecked) {
		t.Errorf("%d findings and %d gaps one by one, and %d and %d together", total, gaps, whole.Total, len(whole.NotChecked))
	}
	if _, err := call(t, conn, "review_firewall", `{"check":"FGT-001"}`); err == nil || !strings.Contains(err.Error(), "no check with this ID. It has OPN-001, ") || strings.Contains(err.Error(), "FGT") {
		t.Errorf("a check of something else: %v", err)
	}
}
