// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := write(t, `{"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"env:X","ca_file":"ca.pem"}]}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.AuditFile != filepath.Join(filepath.Dir(p), "audit.jsonl") || c.FortiGate[0].CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("paths = %q %q", c.AuditFile, c.FortiGate[0].CAFile)
	}
	if c.MaxResultBytes() != 256<<10 || c.Rate() != 60 {
		t.Error("defaults wrong")
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"token in config": `{"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"env:X","token":"abc"}]}`,
		"bad name":        `{"fortigate":[{"name":"FW 1","url":"https://10.0.0.1","credential":"env:X"}]}`,
		"duplicate":       `{"fortigate":[{"name":"a","url":"https://1","credential":"env:X"},{"name":"a","url":"https://2","credential":"env:X"}]}`,
		"no credential":   `{"fortigate":[{"name":"a","url":"https://1"}]}`,
		"relay's own key": `{"fortigate":[{"name":"a","url":"https://1","credential":"dpapi:besfort-relay"}]}`,
		"pin and ca":      `{"fortigate":[{"name":"a","url":"https://1","credential":"env:X","pin_sha256":"x","ca_file":"y"}]}`,
		"rate":            `{"calls_per_minute":100000,"fortigate":[]}`,
	}
	for name, s := range cases {
		if _, err := Load(write(t, s)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "token in config" && !strings.Contains(err.Error(), "token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
