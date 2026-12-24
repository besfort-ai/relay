// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package infisical

import "time"

// SetTimeout changes the time limit for a question and returns what puts it back.
func SetTimeout(d time.Duration) (restore func()) {
	before := timeout
	timeout = d
	return func() { timeout = before }
}
