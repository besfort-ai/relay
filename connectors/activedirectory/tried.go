// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import "github.com/besfort-ai/relay/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:     "Active Directory",
	Guide:    "active-directory-setup.md",
	MadeFor:  "a domain controller with LDAPS",
	Tried:    "one domain on Windows Server 2025. Large domains only simulated",
	NotTried: "an older Windows Server, more than one domain controller, Samba",
	Others:   "the relay reads it and doesn't say that the version is untested.",
}
