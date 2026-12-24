// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !race

package connectortest_test

import (
	"testing"

	"github.com/besfort-ai/relay/internal/connectortest"
)

// Without the race detector one connector gets every planted answer, so it is found whatever answer
// makes it show what it kept. With the race detector the two answers can go to different connectors.
func TestOneConnectorGetsEverything(t *testing.T) {
	problems := connectortest.Problems(toyHarness(showsAtToken), t.TempDir())
	if len(problems) == 0 {
		t.Fatal("no check found it")
	}
	for _, p := range problems {
		if p.Check != connectortest.CheckSecrets {
			t.Errorf("found by %q: %s", p.Check, p)
		}
	}
}
