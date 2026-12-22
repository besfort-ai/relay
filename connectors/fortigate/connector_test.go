// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/connectortest"
	"github.com/besfort-ai/relay/mock/fortios"
	"github.com/besfort-ai/relay/pkg/sdk"
)

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			m, err := fortios.New(credential)
			if err != nil {
				return connectortest.Simulation{}, err
			}
			return connectortest.Simulation{Handler: m}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := fortigate.NewClient(fortigate.DeviceConfig{
				Name: d.Name, URL: d.URL, VDOM: "root", Token: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout,
			})
			if err != nil {
				return nil, err
			}
			return fortigate.New(c)
		},
		ReadPaths: fortigate.AllPaths,
		Query:     []string{"vdom"},
		Local:     []string{"fortigate_list_devices"},
		Args:      map[string][]string{"fortigate_list_policies": {`{}`, `{"policy_id":7}`}},
	})
}
