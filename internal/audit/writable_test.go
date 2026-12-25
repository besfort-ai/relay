// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWritable(t *testing.T) {
	dir := t.TempDir()
	left := func(want ...string) {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != len(want) {
			t.Errorf("there are %v now, want %q, %v", files, want, err)
		}
	}
	path := filepath.Join(dir, "audit.jsonl")
	if err := Writable(path); err != nil {
		t.Errorf("a new file: %v", err)
	}
	if err := Writable(filepath.Join(dir, "a", "b", "audit.jsonl")); err != nil {
		t.Errorf("a new folder: %v", err)
	}
	left()

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Append(Event{Tool: "x", Access: "read", Decision: Allowed, Outcome: OK}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil || len(before) == 0 {
		t.Fatal(len(before), err)
	}
	if err := Writable(path); err != nil {
		t.Errorf("beside a relay that writes: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != string(before) {
		t.Errorf("it changed the file: %v", err)
	}
	left("audit.jsonl")

	// The folder is a file.
	for _, below := range []string{"audit.jsonl", filepath.Join("a", "b", "audit.jsonl")} {
		if err := Writable(filepath.Join(path, below)); err == nil || errors.Is(err, ErrNoFolder) {
			t.Errorf("a file as the folder of %s: %v", below, err)
		}
	}

	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root can write everywhere, and Windows has other rights")
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := Writable(path); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a file that is only readable: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := Writable(filepath.Join(dir, "new.jsonl")); !errors.Is(err, os.ErrPermission) ||
		!strings.Contains(err.Error(), "no file can be made in "+dir) || strings.Contains(err.Error(), ".besfort-") {
		t.Errorf("no new file here: %v", err)
	}
	if err := Writable(filepath.Join(dir, "a", "audit.jsonl")); !errors.Is(err, ErrNoFolder) {
		t.Errorf("no new folder here: %v", err)
	}
}
