// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import (
	"testing"
	"time"
)

func TestTimeForAConnection(t *testing.T) {
	for whole, want := range map[time.Duration]time.Duration{time.Second: 900 * time.Millisecond, 10 * time.Second: 9 * time.Second, 20 * time.Second: 10 * time.Second, time.Hour: 10 * time.Second} {
		if got := forConnection(whole); got != want {
			t.Errorf("of %s: %s, want %s", whole, got, want)
		}
	}
}
