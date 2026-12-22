// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/relay/connectors/fortigate"
	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/mock/fortios"
)

func TestMain(m *testing.M) {
	// Lets the stdio test start this test binary as the relay itself.
	if os.Getenv("BESFORT_RELAY_RUN_MAIN") == "1" {
		os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

func labConfig(t *testing.T) string {
	t.Helper()
	m, err := fortios.New("lab-token")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(m)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	body := fmt.Sprintf(`{"fortigate":[{"name":"lab","url":%q,"vdom":"root","credential":"env:BESFORT_LAB_TOKEN","pin_sha256":%q}]}`,
		ts.URL, fortigate.FormatPin(sum[:]))
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_LAB_TOKEN", "lab-token")
	return cfg
}

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errb)
	return out.String(), errb.String(), code
}

func TestCheckReviewVerify(t *testing.T) {
	cfg := labConfig(t)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "lab: ok, FGT-LAB") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	out, errOut, code = runCLI(t, "--config", cfg, "review")
	if code != 0 || !strings.Contains(out, "# Firewall review: lab") || !strings.Contains(out, "RDP") {
		t.Fatalf("review: %d %s %s", code, out, errOut)
	}
	out, _, code = runCLI(t, "--config", cfg, "review", "--json")
	if code != 0 || !strings.HasPrefix(out, "{") {
		t.Fatalf("review --json: %d %s", code, out)
	}
	out, errOut, code = runCLI(t, "--config", cfg, "audit", "verify")
	if code != 0 || !strings.Contains(out, "2 events, chain intact") {
		t.Fatalf("verify: %d %s %s", code, out, errOut)
	}
}

// A review that fails leaves one line in the audit file.
func TestFailedReview(t *testing.T) {
	cfg := labConfig(t)
	t.Setenv("BESFORT_LAB_TOKEN", "wrong")
	if _, errOut, code := runCLI(t, "--config", cfg, "review"); code != 1 || !strings.Contains(errOut, "token refused") {
		t.Errorf("review: %d %s", code, errOut)
	}
	e := onlyEvent(t, filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if e.Outcome != audit.Failed || e.Removed != 0 || !strings.Contains(e.Error, "token refused") {
		t.Errorf("audit event = %+v", e)
	}
}

// The error of a failed review is checked before it is shown or written.
func TestFailedReviewIsChecked(t *testing.T) {
	const secret = "ENC c2VjcmV0c2VjcmV0c2VjcmV0"
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	shown := failReview(log, audit.Event{Tool: "fortigate_review_policies"}, time.Now(), errors.New("bad name "+secret))
	e := onlyEvent(t, path)
	if e.Outcome != audit.Failed || e.Removed != 1 || !strings.Contains(e.Error, "removed by relay") || strings.Contains(e.Error+shown.Error(), secret) {
		t.Errorf("shown %q, audit event %+v", shown, e)
	}
	log.Close()
	// The audit file can't be written: both problems are shown, still checked.
	shown = failReview(log, audit.Event{}, time.Now(), errors.New("bad name "+secret))
	if !strings.Contains(shown.Error(), "log is closed") || !strings.Contains(shown.Error(), "removed by relay") || strings.Contains(shown.Error(), secret) {
		t.Errorf("shown without an audit file: %q", shown)
	}
}

func onlyEvent(t *testing.T, path string) audit.Event {
	t.Helper()
	line, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var e audit.Event
	if err := json.Unmarshal(line, &e); err != nil {
		t.Fatalf("want one audit line, got %q: %v", line, err)
	}
	return e
}

func TestWrongToken(t *testing.T) {
	cfg := labConfig(t)
	t.Setenv("BESFORT_LAB_TOKEN", "wrong")
	out, _, code := runCLI(t, "--config", cfg, "check")
	if code == 0 || !strings.Contains(out, "token refused") {
		t.Fatalf("check with wrong token: %d %s", code, out)
	}
}

func TestInit(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "sub", "config.json")
	if _, errOut, code := runCLI(t, "--config", cfg, "init"); code != 0 {
		t.Fatal(errOut)
	}
	if _, _, code := runCLI(t, "--config", cfg, "init"); code == 0 {
		t.Error("init overwrote an existing config")
	}
}

func TestUsage(t *testing.T) {
	if _, _, code := runCLI(t); code != 2 {
		t.Error("no command should be a usage error")
	}
	if _, _, code := runCLI(t, "frobnicate"); code != 2 {
		t.Error("unknown command should be a usage error")
	}
	if out, _, code := runCLI(t, "version"); code != 0 || !strings.HasPrefix(out, "besfort ") {
		t.Error("version")
	}
}

// TestStdioMCP starts the relay as a real child process and talks MCP to it
// over stdin and stdout, the way Claude Desktop does.
func TestStdioMCP(t *testing.T) {
	cfg := labConfig(t)
	cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	init := cs.InitializeResult()
	if init.ServerInfo.Name != "besfort" || !strings.Contains(init.Instructions, "read-only") {
		t.Errorf("initialize = %+v", init.ServerInfo)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "fortigate_list_vpn_tunnels"})
	if err != nil || res.IsError {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "to_datacenter") {
		t.Errorf("tunnels: %+v", res.Content)
	}
	if err := cs.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	n, _, err := audit.VerifyFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil || n != 1 {
		t.Fatalf("audit after stdio session = %d, %v\n%s", n, err, stderr.String())
	}
}
