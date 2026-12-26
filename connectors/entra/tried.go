// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import "github.com/besfort-ai/relay/internal/tried"

// Tried is what docs/devices.md would say about this kind.
var Tried = tried.Kind{
	Name:     "Microsoft Entra ID",
	MadeFor:  "Microsoft's global cloud, version 1.0 of Microsoft Graph",
	Tried:    "a simulated sign-in only, made from Microsoft's public guide",
	NotTried: "any real directory",
	Others:   "there is only one version, and Microsoft can change it on any day. When the relay can no longer read what its app may do, it goes on, and every answer says so.",
}
