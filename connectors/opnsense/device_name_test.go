// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"strings"
	"testing"
)

// A typo in the name of a device says so, and which names there are.
func TestUnknownDevice(t *testing.T) {
	t.Parallel()
	_, conn, _, _ := start(t, 0, nil)
	if _, err := call(t, conn, "review_firewall", `{"device":"edgee"}`); err == nil || !strings.Contains(err.Error(), `unknown device "edgee"; configured: edge`) {
		t.Errorf("got %v", err)
	}
}
