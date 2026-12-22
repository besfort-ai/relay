// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Event{Tool: "fortigate_list_policies", Access: "read", Args: json.RawMessage(`{"limit": 5, "device":"fw1"}`), Decision: Allowed, Outcome: OK}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen and continue the chain.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Append(Event{Tool: "x", Access: "read", Decision: Denied, Outcome: Failed})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if e.Seq != 4 {
		t.Errorf("seq = %d, want 4", e.Seq)
	}
	n, last, err := VerifyFile(path)
	if err != nil || n != 4 || last != e.Hash {
		t.Fatalf("verify = %d %s %v", n, last, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v", st.Mode().Perm())
		}
	}
}

// Two relay programs write to one file, for example besfort run and besfort review.
func TestTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var both sync.WaitGroup
	for range 2 {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		both.Go(func() {
			for range 50 {
				if _, err := l.Append(Event{Tool: "x", Access: "read", Decision: Allowed, Outcome: OK}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	both.Wait()
	if n, _, err := VerifyFile(path); err != nil || n != 100 {
		t.Errorf("verify = %d %v", n, err)
	}
}

func TestTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	for i := 0; i < 3; i++ {
		l.Append(Event{Tool: "t", Access: "read", Decision: Allowed, Outcome: OK, ResultBytes: 10})
	}
	l.Close()
	orig, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(orig), "\n")

	edited := strings.Replace(string(orig), `"result_bytes":10`, `"result_bytes":11`, 1)
	dropped := lines[0] + lines[2]
	for name, content := range map[string]string{"edited": edited, "dropped": dropped} {
		os.WriteFile(path, []byte(content), 0o600)
		if _, _, err := VerifyFile(path); err == nil {
			t.Errorf("%s file verified", name)
		}
		if _, err := Open(path); err == nil {
			t.Errorf("%s file opened for append", name)
		}
	}
}

func TestHashIsCanonical(t *testing.T) {
	a := Event{Tool: "t", Args: json.RawMessage(`{"b":1,"a":2}`)}
	b := Event{Tool: "t", Args: json.RawMessage(`{ "a": 2, "b": 1 }`)}
	ha, _ := Hash(a)
	hb, _ := Hash(b)
	if ha != hb {
		t.Error("hash depends on JSON formatting")
	}
}
