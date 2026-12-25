// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/config"
)

// The setting gets from the config to the device, also when its key can't be read.
func TestHideFromTheConfig(t *testing.T) {
	for _, on := range []bool{true, false} {
		device := firewall(config.FortiGate{Name: "fw1", URL: "https://192.0.2.1", HideUsersAndPublicAddresses: on}, "x")
		cl, err := fortigate.NewClient(device)
		if err != nil {
			t.Fatal(err)
		}
		device.Name = "fw2"
		conn, err := fortigate.New(cl, fortigate.Unusable(device, errors.New("no key")))
		if err != nil {
			t.Fatal(err)
		}
		devices := conn.Devices()
		if len(devices) != 2 {
			t.Fatalf("%+v", devices)
		}
		for _, d := range devices {
			if (d.Hide != nil) != on {
				t.Errorf("%v: %+v", on, d.Hide)
			}
		}
	}
}
