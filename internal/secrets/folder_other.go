// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package secrets

import "os"

// MakeFolder makes the folder for a config.
func MakeFolder(dir string) error { return os.MkdirAll(dir, 0o700) }

// ReadFile reads a config.
func ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// ReadTrusted reads a file that decides which devices the relay trusts.
func ReadTrusted(path string) ([]byte, error) { return os.ReadFile(path) }

// ServiceOnly is for Windows, where the service has a connection of its own.
func ServiceOnly() string { return "" }

// OpenFile opens a file that the relay writes to.
func OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, perm)
}
