// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls_test

import (
	"testing"

	"github.com/besfort-ai/relay/internal/devicetls"
)

func TestHost(t *testing.T) {
	for address, want := range map[string]string{
		"https://fw1.example.lan:8443": "fw1.example.lan:8443", "https://192.0.2.1/": "192.0.2.1", "https://[2001:db8::1]:8006": "[2001:db8::1]:8006",
		"https://admin:hunter22@192.0.2.1": "", "https://admin:4815/x@192.0.2.1": "", "https://admin:4815?x@192.0.2.1": "", "https://admin:4815#x@192.0.2.1": "",
		"https://Hunter2/x@192.0.2.1": "", "https://192.0.2.1/ui": "", "http://192.0.2.1": "", "192.0.2.1": "", "https://a:hunter%zz@192.0.2.1": "", "https://": "", "": "",
	} {
		if got := devicetls.Host(address); got != want {
			t.Errorf("%q: %q", address, got)
		}
	}
}
