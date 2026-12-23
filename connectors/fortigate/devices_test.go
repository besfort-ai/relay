// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/mock/fortios"
)

// A device can have a name that sounds like a secret. What the relay says about it stays readable.
func TestNameLikeASecret(t *testing.T) {
	off := httptest.NewTLSServer(nil)
	off.Close()
	for _, name := range []string{"fw-secret", "fw-brennerpass", "fw-pw", "fw_password", "vault-secrets", "token-server", "site-token"} {
		c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: name, URL: off.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.SystemStatus(t.Context())
		if msg, removed := guard.Error(err); removed != 0 || msg != err.Error() {
			t.Errorf("%s: %s", name, msg)
		}
	}
	const url = "https://vault-secrets:8443"
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "vault-secrets", URL: url, Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range conn.Tools() {
		if tool.Name == "fortigate_list_devices" {
			list, err := tool.Call(t.Context(), []byte("{}"))
			if err != nil {
				t.Fatal(err)
			}
			if out, err := guard.Check(list, 1<<20); err != nil || !strings.Contains(string(out.JSON), url) {
				t.Errorf("the list of devices: %s %v", out.JSON, err)
			}
			return
		}
	}
	t.Error("no list of devices")
}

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
