// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/mock/fortios"
)

const token = "test-token-0123456789"

func newLab(t *testing.T) (*fortios.Server, *httptest.Server, string) {
	t.Helper()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(m)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	return m, ts, fortigate.FormatPin(sum[:])
}

func newClient(t *testing.T, url, pin, tok string) *fortigate.Client {
	t.Helper()
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: url, VDOM: "root", Token: tok, PinSHA256: pin})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadsLab(t *testing.T) {
	_, ts, pin := newLab(t)
	c := newClient(t, ts.URL, pin, token)
	ctx := context.Background()

	st, err := c.SystemStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Hostname != "FGT-LAB" || st.Firmware != fortios.Version || st.Model != "FortiGate VM64" {
		t.Errorf("status = %+v", st)
	}
	ifs, err := c.Interfaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ifs[0].Address != "203.0.113.10/29" || ifs[0].Role != "wan" || len(ifs[0].AdminAccess) != 4 {
		t.Errorf("port1 = %+v", ifs[0])
	}
	pols, err := c.Policies(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pols) != 9 || pols[0].ID != 1 || !pols[0].NAT || pols[7].Enabled {
		t.Errorf("policies = %+v", pols)
	}
	addrs, err := c.Addresses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range addrs {
		if a.Name == "Tor-Exit-Nodes" && a.Kind == "group" && len(a.Members) == 2 {
			found = true
		}
		if a.Name == "LAN-Subnet" && a.Value != "192.168.10.0/24" {
			t.Errorf("LAN-Subnet = %+v", a)
		}
	}
	if !found {
		t.Error("address group missing")
	}
	svcs, err := c.Services(ctx)
	if err != nil || len(svcs) != 8 {
		t.Fatalf("services = %v, %v", svcs, err)
	}
	tun, err := c.VPNTunnels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"to_branch": "up", "to_datacenter": "down", "to_partner": "partly up"}
	for _, x := range tun {
		if want[x.Name] != x.Status {
			t.Errorf("tunnel %s = %s, want %s", x.Name, x.Status, want[x.Name])
		}
	}
	hits, err := c.PolicyHits(ctx)
	if err != nil || len(hits) == 0 {
		t.Fatalf("hits = %v, %v", hits, err)
	}
}

func TestOnlyGET(t *testing.T) {
	m, ts, pin := newLab(t)
	c := newClient(t, ts.URL, pin, token)
	// The transport must refuse anything but GET even if code tried.
	tr := fortigate.TransportForTest(c)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, _ := http.NewRequest(method, ts.URL+fortigate.PathPolicies, strings.NewReader("{}"))
		_, err := tr.RoundTrip(req)
		if !errors.Is(err, fortigate.ErrNotReadOnly) {
			t.Errorf("%s: err = %v, want ErrNotReadOnly", method, err)
		}
	}
	if _, err := c.Policies(context.Background()); err != nil {
		t.Fatal(err)
	}
	for method, n := range m.Requests {
		if method != http.MethodGet && n > 0 {
			t.Errorf("device saw %d %s requests", n, method)
		}
	}
}

func TestPinMismatch(t *testing.T) {
	_, ts, _ := newLab(t)
	c := newClient(t, ts.URL, strings.Repeat("00", 32), token)
	_, err := c.SystemStatus(context.Background())
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("err = %v, want pin mismatch", err)
	}
}

func TestNoPinNoCA(t *testing.T) {
	_, ts, _ := newLab(t)
	c := newClient(t, ts.URL, "", token)
	if _, err := c.SystemStatus(context.Background()); err == nil {
		t.Fatal("self-signed certificate accepted without pin or CA")
	}
}

func TestBadToken(t *testing.T) {
	_, ts, pin := newLab(t)
	c := newClient(t, ts.URL, pin, "wrong")
	_, err := c.SystemStatus(context.Background())
	var apiErr *fortigate.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Error("error message contains the token")
	}
}

func TestBadConfig(t *testing.T) {
	cases := []fortigate.DeviceConfig{
		{Name: "a", URL: "http://192.168.1.1", Token: "x"},
		{Name: "a", URL: "https://user:pw@192.168.1.1", Token: "x"},
		{Name: "a", URL: "https://192.168.1.1/api", Token: "x"},
		{Name: "a", URL: "https://192.168.1.1", Token: ""},
		{Name: "", URL: "https://192.168.1.1", Token: "x"},
		{Name: "a", URL: "https://192.168.1.1", Token: "x", PinSHA256: "abc"},
	}
	for _, c := range cases {
		if _, err := fortigate.NewClient(c); err == nil {
			t.Errorf("NewClient(%+v) accepted", c)
		}
	}
}

func lab(t *testing.T, now time.Time) (*fortigate.Connector, *fortios.Server) {
	m, ts, pin := newLab(t)
	m.Now = func() time.Time { return now }
	c := newClient(t, ts.URL, pin, token)
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	fortigate.SetNowForTest(conn, func() time.Time { return now })
	return conn, m
}

func TestReviewLab(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	conn, _ := lab(t, now)
	d, _ := conn.Device("")
	rep, err := conn.Review(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	type key struct {
		rule string
		id   int
		sev  fortigate.Severity
	}
	got := map[key]bool{}
	for _, f := range rep.Findings {
		got[key{f.Rule, f.PolicyID, f.Severity}] = true
	}
	want := []key{
		{"any_any_accept", 1, fortigate.Medium},         // outbound allow all
		{"any_any_accept", 9, fortigate.High},           // LAN to DMZ allow all
		{"logging_off", 2, fortigate.Medium},            // guest without logs
		{"no_security_profiles", 2, fortigate.Low},      // guest not inspected
		{"internet_exposed_service", 3, fortigate.High}, // RDP from internet
		{"unused_policy", 4, fortigate.Low},             // never hit
		{"shadowed_policy", 5, fortigate.Medium},        // hidden by 1
		{"shadowed_policy", 6, fortigate.High},          // deny hidden by allow
		{"stale_policy", 7, fortigate.Low},              // 200 days
		{"disabled_policy", 8, fortigate.Info},
		{"admin_access_on_wan", 0, fortigate.Medium}, // https and ssh on port1
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing finding %+v", w)
		}
	}
	// Shadowed policies 5 and 6 have no hits, but they are not also reported as unused.
	if len(rep.Findings) != len(want) {
		for _, f := range rep.Findings {
			t.Logf("%s %d %s: %s", f.Severity, f.PolicyID, f.Rule, f.Title)
		}
		t.Errorf("got %d findings, want %d", len(rep.Findings), len(want))
	}
	if rep.Counts["high"] != 3 || !rep.HitCountersRead || rep.PoliciesReviewed != 9 || rep.PoliciesEnabled != 8 {
		t.Errorf("report summary = %+v", rep.Counts)
	}
	for i := 1; i < len(rep.Findings); i++ {
		if rank(rep.Findings[i-1].Severity) > rank(rep.Findings[i].Severity) {
			t.Fatal("findings not sorted by severity")
		}
	}
	md := rep.Markdown()
	if !strings.Contains(md, "RDP") || !strings.Contains(md, "| 3 |") {
		t.Errorf("markdown:\n%s", md)
	}
}

func rank(s fortigate.Severity) int {
	return map[fortigate.Severity]int{"high": 0, "medium": 1, "low": 2, "info": 3}[s]
}

func TestReviewWithoutMonitorAccess(t *testing.T) {
	conn, m := lab(t, time.Now())
	m.Hidden[fortigate.PathPolicyHits] = true
	d, _ := conn.Device("")
	rep, err := conn.Review(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if rep.HitCountersRead {
		t.Error("hit counters reported as read")
	}
	for _, f := range rep.Findings {
		if f.Rule == "unused_policy" || f.Rule == "stale_policy" {
			t.Errorf("unexpected %s without counters", f.Rule)
		}
	}
}

func TestToolsLargeConfigPaging(t *testing.T) {
	conn, m := lab(t, time.Now())
	if err := m.SetResults(fortigate.PathPolicies, fortios.GeneratePolicies(2000)); err != nil {
		t.Fatal(err)
	}
	var list = toolByName(t, conn, "fortigate_list_policies")
	out, err := list.Call(context.Background(), json.RawMessage(`{"offset":1990,"limit":50}`))
	if err != nil {
		t.Fatal(err)
	}
	p := out.(*fortigate.Page[fortigate.Policy])
	if p.Total != 2000 || len(p.Items) != 10 || p.More || p.Items[0].ID != 1991 {
		t.Errorf("page = total %d, items %d, more %v", p.Total, len(p.Items), p.More)
	}
	out, err = list.Call(context.Background(), json.RawMessage(`{"limit":5000}`))
	if err != nil {
		t.Fatal(err)
	}
	if p := out.(*fortigate.Page[fortigate.Policy]); len(p.Items) != 500 || !p.More {
		t.Errorf("limit not capped: %d", len(p.Items))
	}
	if _, err := list.Call(context.Background(), json.RawMessage(`{"offset":-1}`)); err == nil {
		t.Error("negative offset accepted")
	}
	if _, err := list.Call(context.Background(), json.RawMessage(`{"password":"x"}`)); err == nil {
		t.Error("unknown argument accepted")
	}
	// The review still runs on a large config.
	d, _ := conn.Device("")
	if _, err := conn.Review(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func TestEveryToolRuns(t *testing.T) {
	conn, _ := lab(t, time.Now())
	for _, tool := range conn.Tools() {
		if tool.Access.String() != "read" {
			t.Errorf("%s is not read-only", tool.Name)
		}
		if _, err := tool.Call(context.Background(), nil); err != nil {
			t.Errorf("%s: %v", tool.Name, err)
		}
	}
	if _, err := toolByName(t, conn, "fortigate_get_system_status").Call(context.Background(), json.RawMessage(`{"device":"nope"}`)); err == nil {
		t.Error("unknown device accepted")
	}
}

func toolByName(t *testing.T, conn *fortigate.Connector, name string) interface {
	Call(context.Context, json.RawMessage) (any, error)
} {
	t.Helper()
	for _, tool := range conn.Tools() {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}
