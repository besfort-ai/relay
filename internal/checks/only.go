// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"slices"
	"strings"
)

// Find returns the check with this ID, in small or capital letters. The error doesn't repeat what somebody asked for.
func (s System) Find(id string) (*Check, error) {
	var ids []string
	for _, c := range s.Checks {
		if strings.EqualFold(c.ID, strings.TrimSpace(id)) {
			return c, nil
		}
		ids = append(ids, c.ID)
	}
	return nil, fmt.Errorf("the review of this device has no check with this ID. It has %s", strings.Join(ids, ", "))
}

// Only is the part of a report that is about this check: its findings, what is not known for it, and the notes with
// one more in front. findings are those of the whole report. id reads the check from a finding, gapID from a gap.
func Only[F, G any](c *Check, findings []F, gaps []G, notes []string, id func(F) string, gapID func(G) string) ([]F, []G, []string) {
	note := "Only the findings of " + c.ID + " are here. The counts are about the whole review."
	var first []string
	for _, other := range c.LeavesTo {
		if slices.ContainsFunc(findings, func(f F) bool { return id(f) == other }) {
			first = append(first, other)
		}
	}
	if len(first) > 0 {
		names := strings.Join(first, " and ")
		note += " " + c.ID + " leaves out what " + names + " can name already, so no finding here doesn't mean that all is fine. Ask for " + names + " too."
	}
	return slices.DeleteFunc(slices.Clone(findings), func(f F) bool { return id(f) != c.ID }),
		slices.DeleteFunc(slices.Clone(gaps), func(g G) bool { return gapID(g) != c.ID }),
		slices.Insert(slices.Clone(notes), 0, note)
}
