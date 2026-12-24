// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !race

package connectortest

// lanes is how many plants checkSecrets tries at the same time. Without the race detector it is one:
// a single connector gets every plant, so whatever it keeps from one, it can show at any later one.
const lanes = 1
