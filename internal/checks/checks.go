// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package checks is the common form of everything a review finds, whatever system it looks
// at. A Check is described in one place, and the code that finds something refers to it.
package checks

import (
	"fmt"
	"slices"
	"strings"
)

// Severity says how bad something is.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

// Severities are all of them, the worst first.
var Severities = []Severity{High, Medium, Low, Info}

// Check describes one thing a review looks for.
type Check struct {
	// ID is a short prefix for the system and a number, such as FGT-001. It never means
	// something else later, also not when the check is gone.
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"-"` // the usual one
	// Unless says when the severity is another one, and which.
	Unless string `json:"-"`
	Reason string `json:"reason"`         // why it matters
	Fix    string `json:"fix"`            // what to do
	Docs   string `json:"docs,omitempty"` // the maker's documentation

	// The guide says more than an answer for an AI has room for.
	Example string `json:"-"` // one case that sets it off
	Repair  string `json:"-"` // where to do it on the device's own pages
	Leave   string `json:"-"` // when it is fine to leave it
}

// Finding is one case of a check. Why it matters and how to fix it are the same for all cases,
// so they stand in the check and not here.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Object   string   `json:"object"` // what it is about, such as "policy 3 (guest)"
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
}

// Found makes a finding of this check with its usual severity.
func (c *Check) Found(object, title, detail string) Finding {
	return Finding{ID: c.ID, Severity: c.Severity, Object: object, Title: title, Detail: detail}
}

// Used returns the checks that the findings refer to, in the order of all.
func Used[F any](all []*Check, findings []F, id func(F) string) []*Check {
	return slices.DeleteFunc(slices.Clone(all), func(c *Check) bool {
		return !slices.ContainsFunc(findings, func(f F) bool { return id(f) == c.ID })
	})
}

// System is one kind of device or service with its checks.
type System struct {
	Name   string
	Note   string // for the documentation, such as where the ideas come from
	Checks []*Check
	// NotLookedAt is what somebody could expect from the review, and it doesn't look at.
	NotLookedAt []string
}

// newer names what the newest release doesn't look at yet. It goes out together with the next one.
const newer = "**Not in v0.1.0:** FGT-002 also counts policies for certain sources. FGT-001 and FGT-002 also count services " +
	"that open every port only together, such as `ALL_TCP` with `ALL_UDP`. FGT-003 also says when a service is only for certain " +
	"destinations. FGT-007 and FGT-008 also look at the traffic and at open sessions. FGT-011 and FGT-012 are new. " +
	"The report also asks about an interface that looks like a line to the internet but doesn't have the role WAN.\n\n"

// Page writes the documentation of all checks, for docs/checks.md.
func Page(systems []System) string {
	var b strings.Builder
	b.WriteString("# Checks\n\nWhat the reviews look for. A check runs only when somebody asks for a review.\n" +
		"An ID never gets another meaning. \"Why it matters\" and \"What to do\" are the same words as in a report.\n\n" +
		newer + "<!-- Made from the code by: make docs -->\n")
	for _, s := range systems {
		fmt.Fprintf(&b, "\n## %s\n", s.Name)
		if s.Note != "" {
			fmt.Fprintf(&b, "\n%s\n", s.Note)
		}
		for _, c := range s.Checks {
			severity := string(c.Severity)
			if c.Unless != "" {
				severity += ", " + c.Unless
			}
			fmt.Fprintf(&b, "\n### %s: %s\n\n- Severity: %s\n- Example: %s\n- Why it matters: %s\n- What to do: %s\n- Where: %s\n- Fine to leave: %s\n",
				c.ID, c.Title, severity, c.Example, c.Reason, c.Fix, c.Repair, c.Leave)
			if c.Docs != "" {
				fmt.Fprintf(&b, "- [Documentation of the maker](%s)\n", c.Docs)
			}
		}
		if len(s.NotLookedAt) > 0 {
			fmt.Fprintf(&b, "\n### What the %s review does not look at\n\nNo finding about these does not mean that they are fine.\n\n- %s\n", s.Name, strings.Join(s.NotLookedAt, "\n- "))
		}
	}
	return b.String()
}

// Gap says what a check could not look at, and why.
type Gap struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}
