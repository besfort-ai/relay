// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package secrets

import "context"

// DefaultDPAPIDir is empty outside Windows.
func DefaultDPAPIDir() string { return "" }

type dpapiStore struct{ dir string }

func (dpapiStore) Get(context.Context, string) (string, error) { return "", ErrUnsupported }
