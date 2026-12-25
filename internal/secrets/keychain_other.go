// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !darwin

package secrets

import "context"

type keychainStore struct{}

func (keychainStore) Get(context.Context, string) (string, error) { return "", ErrUnsupported }

func (keychainStore) elsewhere() bool { return true }
