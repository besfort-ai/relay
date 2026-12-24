// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package connectortest

import "testing"

func closeFile(*testing.T, string) error { return nil }
