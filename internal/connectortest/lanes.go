// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !race

package connectortest

// lanes is how many plants checkSecrets tries at the same time. Without the race detector it is one:
// a single connector gets the plants one after the other, so whatever it keeps from one, it can show
// at a later one. When it no longer asks the device after an answer, a new one takes its place.
const lanes = 1
