// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build race

package connectortest

// lanes is more than one here, because the race detector makes each call many times slower. A connector
// then gets a part of the plants, so the run without it finds more. It is a fixed number, so that every
// computer tries the same ones after each other.
const lanes = 8
