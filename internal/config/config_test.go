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

func TestInfisical(t *testing.T) {
	const (
		device = `"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"infisical:fw1"}]`
		place  = `"url":"https://keys","project_id":"6f1c-made-up","environment":"prod","client_id":"9a2b-made-up"`
		rest   = place + `,"credential":"env:X"`
	)
	p := write(t, `{"infisical":{`+place+`,"path":"/network/firewalls/","credential":"systemd:infisical","ca_file":"ca.pem"},`+device+`}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Infisical.CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("%+v", c.Infisical)
	}
	// The secret that opens Infisical must not go to a FortiGate, also beside an OpenBao.
	mixed := `{"openbao":{"url":"https://bao","credential":"env:X"},"infisical":{` + place + `,"credential":"systemd:infisical"},"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"SYSTEMD:Infisical"}]}`
	if _, err := Load(write(t, mixed)); err == nil || !strings.Contains(err.Error(), "the one that opens Infisical") {
		t.Errorf("the same credential twice: %v", err)
	}
	// And neither to the other server.
	if _, err := Load(write(t, `{"openbao":{"url":"https://bao","credential":"ENV:x"},"infisical":{`+rest+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), "the secret that opens the other") {
		t.Errorf("one credential for both servers: %v", err)
	}
	for _, other := range []string{"", `"openbao":{"url":"https://bao","credential":"env:X"},`} {
		if _, err := Load(write(t, `{`+other+device+`}`)); err == nil || !strings.Contains(err.Error(), `no part "infisical"`) {
			t.Errorf("without the part: %v", err)
		}
	}
	for part, want := range map[string]string{
		`"credential":"env:X"`:                              "url must be",
		strings.Replace(rest, "https", "http", 1):           "url must be",
		strings.Replace(rest, "keys", "me:hunter2@keys", 1): "url must be",
		strings.Replace(rest, "keys", "keys/api", 1):        "url must be",
		place:                                                       "client secret for Infisical is kept",
		place + `,"credential":"infisical:x"`:                       "can't be in Infisical itself",
		place + `,"credential":"openbao:x"`:                         "can't be in OpenBao itself",
		place + `,"credential":"dpapi:besfort-relay"`:               "for the relay's own key",
		rest + `,"path":"../x"`:                                     "path may hold only",
		rest + `,"path":"a//b"`:                                     "path may hold only",
		rest + `,"pin_sha256":"x","ca_file":"y"`:                    "not both",
		rest + `,"client_secret":"hunter2"`:                         "unknown field",
		strings.Replace(rest, "6f1c-made-up", "", 1):                "project_id is missing",
		strings.Replace(rest, "prod", "a b", 1):                     "environment is missing, or holds",
		strings.Replace(rest, `"client_id":"9a2b-made-up",`, "", 1): "client_id is missing",
	} {
		if _, err := Load(write(t, `{"infisical":{`+part+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", part, err)
		}
	}
}

func TestOpenBao(t *testing.T) {
	const device = `"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"openbao:fw1"}]`
	p := write(t, `{"openbao":{"url":"https://bao.example.lan:8200/","folder":"network/firewalls","credential":"systemd:openbao","ca_file":"ca.pem"},`+device+`}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.OpenBao.MountOrDefault() != "secret" || c.OpenBao.CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("%+v", c.OpenBao)
	}
	// The secret that opens OpenBao must not go to a FortiGate.
	mixed := `{"openbao":{"url":"https://bao","credential":"systemd:openbao"},"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"SYSTEMD:OpenBao"}]}`
	if _, err := Load(write(t, mixed)); err == nil || !strings.Contains(err.Error(), "the one that opens OpenBao") {
		t.Errorf("the same credential twice: %v", err)
	}
	if _, err := Load(write(t, `{`+device+`}`)); err == nil || !strings.Contains(err.Error(), `no part "openbao"`) {
		t.Errorf("without the part: %v", err)
	}
	for part, want := range map[string]string{
		`"credential":"env:X"`:                                                    "url must be",
		`"url":"http://bao","credential":"env:X"`:                                 "url must be",
		`"url":"https://me:hunter2@bao","credential":"env:X"`:                     "url must be",
		`"url":"https://bao/ui","credential":"env:X"`:                             "url must be",
		`"url":"https://bao"`:                                                     "credential is missing",
		`"url":"https://bao","credential":"openbao:x"`:                            "can't be in OpenBao itself",
		`"url":"https://bao","credential":"dpapi:besfort-relay"`:                  "for the relay's own key",
		`"url":"https://bao","credential":"env:X","folder":"../sys"`:              "folder may hold only",
		`"url":"https://bao","credential":"env:X","folder":"a/../b"`:              "folder may hold only",
		`"url":"https://bao","credential":"env:X","mount":"/secret"`:              "mount may hold only",
		`"url":"https://bao","credential":"env:X","namespace":"a b"`:              "namespace may hold only",
		`"url":"https://bao","credential":"env:X","pin_sha256":"x","ca_file":"y"`: "not both",
		`"url":"https://bao","credential":"env:X","token":"hunter2"`:              "unknown field",
	} {
		if _, err := Load(write(t, `{"openbao":{`+part+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", part, err)
		}
	}
}
