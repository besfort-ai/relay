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
	Checks []*Check
}

// Page writes the documentation of all checks, for docs/checks.md.
func Page(systems []System) string {
	var b strings.Builder
	b.WriteString("# Checks\n\nWhat the reviews look for. A check runs only when somebody asks for a review.\n" +
		"An ID never gets another meaning.\n\n<!-- Made from the code by: make docs -->\n")
	for _, s := range systems {
		fmt.Fprintf(&b, "\n## %s\n", s.Name)
		for _, c := range s.Checks {
			severity := string(c.Severity)
			if c.Unless != "" {
				severity += ", " + c.Unless
			}
			fmt.Fprintf(&b, "\n### %s: %s\n\n- Severity: %s\n- Why it matters: %s\n- What to do: %s\n", c.ID, c.Title, severity, c.Reason, c.Fix)
			if c.Docs != "" {
				fmt.Fprintf(&b, "- [Documentation of the maker](%s)\n", c.Docs)
			}
		}
	}
	return b.String()
}
