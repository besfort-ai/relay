// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows && !darwin

package main

import (
	"os"
	"regexp"
	"strings"
)

// plain keeps a name that somebody gave their own system out.
var plain = regexp.MustCompile(`(?m)^(ID|VERSION_ID)="?((?:ubuntu|debian|rhel|centos|rocky|almalinux|ol|fedora|amzn|alpine|arch|opensuse-leap|opensuse-tumbleweed|sles|[0-9]{1,8}(?:\.[0-9]{1,6}){0,3}))"?$`)

// systemVersion is the version of the system, or nothing.
func systemVersion() string {
	b, _ := os.ReadFile("/etc/os-release")
	return versionIn(string(b))
}

func versionIn(release string) string {
	found := map[string]string{}
	for _, m := range plain.FindAllStringSubmatch(release, -1) {
		found[m[1]] = m[2]
	}
	return strings.TrimSpace(found["ID"] + " " + found["VERSION_ID"])
}
