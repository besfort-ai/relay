// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import "net/url"

// Host reads the address of a device from the config: the host, with its port when there is one. The
// address has to be https://host[:port] and nothing else. For everything else Host gives nothing.
func Host(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return u.Host
}
