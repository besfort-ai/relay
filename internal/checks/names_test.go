// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks_test

import (
	"strings"
	"testing"

	"github.com/besfort-ai/relay/internal/checks"
	"github.com/besfort-ai/relay/internal/guard"
)

// The longest name is shown as it is. A longer one is left out, and only that one.
func TestLongestName(t *testing.T) {
	for n, shown := range map[int]bool{1000: true, 1001: false} {
		name := strings.Repeat("n", n)
		res, err := guard.Check(map[string]string{"title": checks.Sentence(t.Context(), checks.Name("LAN")+" and "+checks.Bracketed(name)+" are open")}, 0)
		if err != nil {
			t.Fatal(err)
		}
		want := "LAN and (" + name + ") are open"
		if !shown {
			want = "LAN and (name not shown) are open"
		}
		if text := string(res.JSON); !strings.Contains(text, want) || (len(res.Warnings) == 0) != shown {
			t.Errorf("%d bytes: %s, %v", n, text, res.Warnings)
		}
	}
}
