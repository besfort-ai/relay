// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import "github.com/besfort-ai/relay/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:     "Network switch",
	Guide:    "switch-setup.md",
	MadeFor:  "any brand, with SNMPv3 and SHA-2 or with SNMPv2c and the standard tables",
	Tried:    "simulated switches only. Status, interfaces and neighbors also with the SNMP and LLDP services of a Linux computer",
	NotTried: "any real switch",
	Others:   "the relay doesn't look at brand or version. The answer names what a switch gives no data for.",
}
