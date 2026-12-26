// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/mcpserver"
	"github.com/besfort-ai/relay/mock/fortios"
	"github.com/besfort-ai/relay/pkg/link"
	"github.com/besfort-ai/relay/pkg/sdk"
)

type keepsLines struct{ lines []audit.Event }

func (k *keepsLines) Append(e audit.Event) (audit.Event, error) {
	k.lines = append(k.lines, e)
	return e, nil
}

// peopled puts people and public addresses into every text that somebody can type into a FortiGate.
func peopled(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		if t["policyid"] == 7.0 {
			t["users"], t["groups"], t["fsso-groups"] = refsOf("Anna Planted"), refsOf("anna@planted.example"), refsOf("CN=Planted")
		}
		if t["policyid"] == 8.0 { // more than ten, so that the number of one starts like another
			var many []any
			for i := range 9 {
				many = append(many, refsOf(fmt.Sprintf("Planted %d", i))...)
			}
			t["users"] = many
		}
		for k := range t {
			if k != "users" && k != "groups" && k != "fsso-groups" {
				t[k] = peopled(t[k], k)
			}
		}
		for id, name := range map[float64]string{4: "public-web-1", 5: "x@planted.example", 6: "X@planted.example"} { // the last two look the same in an answer
			if services, ok := t["service"].([]any); ok && t["policyid"] == id {
				t["service"] = append(services, refsOf(name)...)
			}
		}
	case []any:
		for i := range t {
			t[i] = peopled(t[i], key)
		}
	case string:
		switch {
		case slices.Contains([]string{"comment", "comments", "description"}, key):
			return "Ben Planted has it"
		case slices.Contains([]string{"", "all", "none", "ALL", "always"}, t):
		case slices.Contains([]string{"name", "p2name", "alias", "hostname", "interface-name", "extintf", "schedule", "q_origin_key", "interface", "zone", "fqdn"}, key):
			return t + "_198.51.100.77_2001:db8::77/64_c.planted@example.com_site:2001:db8::78_198-51-100-77_198.51.100.78/1_198.51.100.1..198.51.100.9"
		}
	}
	return v
}

func refsOf(name string) []any { return []any{map[string]any{"name": name}} }

// peopledTools are the tools of a simulated FortiGate with people in it.
func peopledTools(t *testing.T, hide bool) (*mcpserver.Tools, []*sdk.Tool) {
	t.Helper()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, r)
		var answer map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
			t.Error(err)
		}
		answer["results"] = peopled(answer["results"], "")
		w.WriteHeader(rec.Code)
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	cl, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, Token: token, PinSHA256: devicetls.FormatPin(sum[:]), Hide: hide})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &keepsLines{}, CallsPerMinute: 60000}, conn)
	if err != nil {
		t.Fatal(err)
	}
	return tools, conn.Tools()
}

// Whatever a tool says about a FortiGate with this setting, no user, no comment, no e-mail address
// and no public address is in it.
func TestNobodyLeavesTheRelay(t *testing.T) {
	real := regexp.MustCompile(`(?i)planted|198.51.100|203\.0\.113\.|192\.0\.2\.|2001:db8`)
	const aim = `{"source_ip":"192.168.10.41","destination_ip":"172.16.10.20","port":443}`
	found := map[bool]map[string]bool{false: {}, true: {}}
	for hide := range found {
		tools, all := peopledTools(t, hide)
		for _, tool := range all {
			for _, args := range []string{`{}`, `{"source_ip":"10.20.1.1","destination_ip":"192.168.10.50"}`, `{"name":"all"}`, aim} {
				res := tools.RunLink(t.Context(), link.Call{Tool: tool.Name, Args: json.RawMessage(args)})
				if res.Failed && args == `{}` && tool.Name != "find_object_uses" && tool.Name != "find_deciding_rule" { // these need more
					t.Errorf("%s: %v", tool.Name, res.Texts)
				}
				if res.Failed && args == aim && tool.Name == "find_deciding_rule" {
					t.Errorf("%s: %v", tool.Name, res.Texts)
				}
				if res.Failed && strings.Contains(res.Texts[0], "invalid arguments") {
					continue
				}
				for _, text := range res.Texts {
					if at := real.FindStringIndex(text); at != nil {
						found[hide][tool.Name] = true
						if hide {
							t.Errorf("%s %s: %s", tool.Name, args, text[max(0, at[0]-60):min(len(text), at[1]+60)])
						}
					}
				}
				if hide && args == `{}` && !res.Failed && tool.Name != "get_firewall_rule_hits" && !strings.Contains(res.Texts[len(res.Texts)-1], "hidden_notice") {
					t.Errorf("%s doesn't say that something is hidden: %s", tool.Name, res.Texts[len(res.Texts)-1])
				}
			}
		}
	}
	// Without the setting, nearly every tool names somebody. So the check above can find them.
	if names := slices.Sorted(maps.Keys(found[false])); len(names) < 9 || !found[false]["find_object_uses"] {
		t.Errorf("only these name anybody: %v", names)
	}
}
