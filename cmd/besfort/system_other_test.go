// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows && !darwin

package main

import "testing"

func TestVersionOfTheSystem(t *testing.T) {
	for in, want := range map[string]string{
		"NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"26.04\"\n": "ubuntu 26.04",
		"ID=\"rhel\"\nVERSION_ID=\"10.1\"\n":                 "rhel 10.1",
		"ID=zebra\nVERSION_ID=\"12-zebra\"\n":                "",
		"":                                                   "",
	} {
		if got := versionIn(in); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
}
