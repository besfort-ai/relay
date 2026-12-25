// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import "golang.org/x/sys/unix"

// systemVersion is the version of the system, or nothing.
func systemVersion() string {
	v, _ := unix.Sysctl("kern.osproductversion")
	return v
}
