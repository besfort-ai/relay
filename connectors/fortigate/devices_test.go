// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"net/http/httptest"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/mock/fortios"
)

func TestDevicesThatAnswerAndNot(t *testing.T) {
	m, err := fortios.New("tok")
	if err != nil {
		t.Fatal(err)
	}
	up, off := httptest.NewTLSServer(m), httptest.NewTLSServer(m)
	defer up.Close()
	sum := sha256.Sum256(up.Certificate().Raw)
	off.Close()
	var clients []*fortigate.Client
	for _, d := range []fortigate.DeviceConfig{{Name: "a", URL: up.URL, Token: "tok"}, {Name: "b", URL: off.URL, Token: "tok"}, {Name: "c", URL: up.URL, Token: "wrong"}} {
		d.PinSHA256 = devicetls.FormatPin(sum[:])
		c, err := fortigate.NewClient(d)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	c, err := fortigate.New(clients...)
	if err != nil {
		t.Fatal(err)
	}
	got := c.Devices()
	if len(got) != 3 || "https://"+got[1].Address != off.URL {
		t.Fatalf("%+v", got)
	}
	for i, answers := range []bool{true, false, false} {
		if version, err := got[i].Check(t.Context()); (err == nil) != answers || (version != "") != answers {
			t.Errorf("%s: %q %v", got[i].Name, version, err)
		}
	}
}
