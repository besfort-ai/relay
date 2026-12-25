// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import "github.com/besfort-ai/relay/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:     "OPNsense",
	Guide:    "opnsense-setup.md",
	MadeFor:  "OPNsense 26.7",
	Tried:    "OPNsense 26.7.11 in a virtual machine, with made-up rules",
	NotTried: "a firewall in real use, a VPN that works, two firewalls that stand in for each other",
	Others:   "the relay refuses a version before 26.7. From the next line on, such as 27.1, it says with the answer that the version is untested. With another 26.7 than the tried one it says nothing.",
}
