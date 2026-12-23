// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/checks"
)

// docs/checks.md is made from the checks in the code. "make docs" writes it.
func TestChecksPage(t *testing.T) {
	const path = "../../docs/checks.md"
	want := checks.Page([]checks.System{fortigate.Checks})
	if os.Getenv("BESFORT_WRITE_DOCS") == "1" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("docs/checks.md is out of date, run: make docs (%v)", err)
	}
}
