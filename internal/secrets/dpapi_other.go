// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package secrets

import "context"

type dpapiStore struct{}

func (dpapiStore) Get(context.Context, string) (string, error) { return "", ErrUnsupported }

func (dpapiStore) elsewhere() bool { return true }
