// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"testing"

	"github.com/besfort-ai/relay/connectors/activedirectory"
	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/connectors/opnsense"
	"github.com/besfort-ai/relay/connectors/switches"
	"github.com/besfort-ai/relay/internal/checks"
)

// docs/checks.md is made from the checks in the code. "make docs" writes it.
func TestChecksPage(t *testing.T) {
	const path = "../../docs/checks.md"
	systems := []checks.System{fortigate.Checks, opnsense.Checks, switches.Checks, activedirectory.Checks}
	want := checks.Page(systems)
	if os.Getenv("BESFORT_WRITE_DOCS") == "1" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("docs/checks.md is out of date, run: make docs (%v)", err)
	}
	for _, system := range systems {
		for _, c := range system.Checks {
			if c.Example == "" || c.Repair == "" || c.Leave == "" {
				t.Errorf("%s has no example, no place to change it, or doesn't say when it is fine to leave it", c.ID)
			}
		}
	}
}
