// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"slices"
	"strings"
	"testing"
)

func TestOnly(t *testing.T) {
	s := System{Checks: []*Check{{ID: "X-001"}, {ID: "X-002"}, {ID: "X-003", LeavesTo: []string{"X-001", "X-002"}}}}
	c, err := s.Find(" x-003 ")
	if err != nil {
		t.Fatal(err)
	}
	same := func(id string) string { return id }
	notes, gone := []string{"as before"}, []string{"X-001", "X-003", "X-002"}
	for names, all := range map[string][]string{"": {"X-003", "X-003"}, "X-002": {"X-003", "X-002", "X-003"}, "X-001 and X-002": {"X-002", "X-003", "X-001", "X-003", "X-001"}} {
		before := slices.Clone(all)
		findings, gaps, said := Only(c, all, gone, notes, same, same)
		if !slices.Equal(findings, []string{"X-003", "X-003"}) || !slices.Equal(gaps, []string{"X-003"}) || len(said) != 2 || said[1] != "as before" {
			t.Errorf("%v %v %q", findings, gaps, said)
		}
		if strings.Contains(said[0], "leaves out what "+names+" can name") != (names != "") || strings.Contains(said[0], "leaves out") != (names != "") {
			t.Errorf("%q: %s", names, said[0])
		}
		if !slices.Equal(all, before) || gone[0] != "X-001" || len(notes) != 1 {
			t.Errorf("the report itself changed: %v %v %v", all, gone, notes)
		}
	}
	// It could be a password that somebody put into the wrong place.
	for _, id := range []string{"", "x-0031", "Winter-Moor42"} {
		if _, err := s.Find(id); err == nil || err.Error() != "the review of this device has no check with this ID. It has X-001, X-002, X-003" {
			t.Errorf("%q: %v", id, err)
		}
	}
}
