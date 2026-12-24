// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Event{Tool: "list_firewall_rules", Access: "read", Args: json.RawMessage(`{"limit": 5, "device":"fw1"}`), Decision: Allowed, Outcome: OK}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	// Reopen and continue the chain.
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	signs := strings.Repeat("<&>", 1000)
	e, err := l.Append(Event{Tool: "x", Access: "read", Args: json.RawMessage(`{"name":"` + signs + `"}`), Decision: Denied, Outcome: Failed})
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
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte(signs)) {
		t.Errorf("the line is longer than what was asked, or %v", err)
	}
	// Older versions wrote these signs as \u003c and so on. Their files stay valid.
	older := strings.NewReplacer("<", `\u003c`, "&", `\u0026`, ">", `\u003e`).Replace(string(b))
	if err := os.WriteFile(path, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, _, err := VerifyFile(path); err != nil || n != 4 {
		t.Errorf("a file of an older version: %d, %v", n, err)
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

// When only half a line could be written, Append takes it back the way it is done here.
func TestHalfLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e := Event{Tool: "x", Access: "read", Decision: Allowed, Outcome: OK}
	if _, err := l.Append(e); err != nil {
		t.Fatal(err)
	}
	if err := write(l.f, []byte(`{"seq":2,"ti`), l.size); err != nil {
		t.Fatal(err)
	}
	if err := l.f.Truncate(l.size); err != nil {
		t.Errorf("the half line stays in the file: %v", err)
	}
	if _, err := l.Append(e); err != nil {
		t.Errorf("the next line: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, _, err := Verify(bytes.NewReader(b)); err != nil || n != 2 {
		t.Errorf("%d lines, %v", n, err)
	}
}

// Somebody reads while a relay writes. The half line of the moment is not a mistake in the file.
func TestReadWhileARelayWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := l.Append(Event{Tool: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	put := func(b []byte) {
		t.Helper()
		if _, err := f.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	put(lines[0])
	put(lines[1][:12])

	type answer struct {
		n   int64
		err error
	}
	read := make(chan answer, 1)
	go func() {
		n, _, err := VerifyFile(path)
		read <- answer{n, err}
	}()
	select {
	case a := <-read:
		t.Fatalf("it did not wait for the end of the line: %+v", a)
	case <-time.After(300 * time.Millisecond):
	}
	put(lines[1][12:])
	if a := <-read; a.err != nil || a.n != 2 {
		t.Errorf("after the end of the line: %+v, want 2 lines", a)
	}

	// What comes after the start is left out.
	again, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	start := time.Now()
	r, err := Whole(again)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took >= 2*time.Second {
		t.Errorf("it waited %v, although no line is half written", took)
	}
	put(lines[2][:12])
	if n, _, err := Verify(r); err != nil || n != 2 {
		t.Errorf("%d lines, %v, want 2", n, err)
	}
	// Without a relay that writes, a half line is a mistake in the file.
	if _, _, err := VerifyFile(path); err == nil {
		t.Error("a half line that stays is no mistake")
	}
}

func TestAFolderIsNoAuditFile(t *testing.T) {
	if _, _, err := VerifyFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "folder") {
		t.Errorf("the error: %v", err)
	}
}

// When the half line can't be taken back either, the error says so.
func TestHalfLineStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if l.f, err = os.Open(path); err != nil { // only for reading
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Append(Event{Tool: "x"}); err == nil || !strings.Contains(err.Error(), "truncate") {
		t.Errorf("the error: %v", err)
	}
}

func TestTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, _ := Open(path)
	for i := 0; i < 3; i++ {
		l.Append(Event{Tool: "t", Access: "read", Decision: Allowed, Outcome: OK, ResultBytes: 10, Args: json.RawMessage(`{"id":9007199254740992}`)})
	}
	l.Close()
	orig, _ := os.ReadFile(path)
	lines := strings.SplitAfter(string(orig), "\n")

	edited := strings.Replace(string(orig), `"result_bytes":10`, `"result_bytes":11`, 1)
	dropped := lines[0] + lines[2]
	next := strings.Replace(string(orig), "9007199254740992", "9007199254740993", 1) // the same as a float64
	cases := map[string]string{"edited": edited, "dropped": dropped, "next number": next}
	for name, more := range map[string]string{"new name": `{"note":"x",`, "double name": `{"tool":"x",`, "upper case": `{"TOOL":"x",`} {
		cases[name] = lines[0] + strings.Replace(lines[1], "{", more, 1) + lines[2]
	}
	for name, content := range cases {
		os.WriteFile(path, []byte(content), 0o600)
		if _, _, err := VerifyFile(path); err == nil {
			t.Errorf("%s file verified", name)
		}
		if _, err := Open(path); err == nil {
			t.Errorf("%s file opened for append", name)
		}
	}
}

// Only the order of the names and the spaces may differ, because the hash allows that too.
func TestOrderOfNamesDoesNotMatter(t *testing.T) {
	var line bytes.Buffer
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Append(Event{Tool: "t", Client: "a <b> & c", Args: json.RawMessage(`{"b":1.0,"a":[]}`), Outcome: OK})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	b, _ := json.Marshal(e)
	var names map[string]json.RawMessage
	if err := json.Unmarshal(b, &names); err != nil {
		t.Fatal(err)
	}
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(names); err != nil { // sorted by name
		t.Fatal(err)
	}
	if n, _, err := Verify(&line); n != 1 || err != nil {
		t.Errorf("%d events, %v", n, err)
	}
	if n, _, err := VerifyFile(path); n != 1 || err != nil {
		t.Errorf("as written: %d events, %v", n, err)
	}
}

func TestNumbersInArguments(t *testing.T) {
	for number, want := range map[string]bool{
		"0": true, "-1.50": true, "0.1": true, "1e3": true, "1700000000000": true, "0.30000000000000004": true,
		"12345678901234567890": false, "0.12345678901234567890": false, "1e-400": false, "1e400": false,
	} {
		if got := Fits(json.RawMessage(`{"n":[` + number + `]}`)); got != want {
			t.Errorf("%s: fits = %v", number, got)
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
