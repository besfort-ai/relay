// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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

// A full disk lets this user open the file, and still no call can be written down.
func TestWritableOnAFullDisk(t *testing.T) {
	was := fill
	t.Cleanup(func() { fill = was })
	full := errors.New("no space left on device")
	fill = func(f *os.File) error {
		if err := was(f); err != nil { // the real one works here
			return err
		}
		if info, err := f.Stat(); err != nil || info.Size() < 64<<10 {
			t.Errorf("too little was written: %v, %v", info, err)
		}
		return &os.PathError{Op: "write", Path: f.Name(), Err: full}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	for _, there := range []bool{false, true} {
		folder := dir
		if there {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			// Windows can have a short name for the folder, and here the error has the long one.
			real, err := filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal(err)
			}
			folder = real
		}
		if err := Writable(path); !errors.Is(err, ErrNoRoom) || !errors.Is(err, full) || !strings.Contains(err.Error(), folder+":") || strings.Contains(err.Error(), ".besfort-") {
			t.Errorf("a full disk, with the file there: %v: %v", there, err)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Errorf("there are %v now, want only the audit file, %v", files, err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	// Linux has a file that is always full. A record that is a link to it lies on that "disk".
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := was(f); !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("a file that is full: %v", err)
	}
}

// The room counts where the record really is, not where a link to it lies.
func TestWritableFollowsALink(t *testing.T) {
	wasMade := makeProbe
	t.Cleanup(func() { makeProbe = wasMade })
	other, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "record"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(filepath.Join(other, "record"), link); err != nil {
		t.Skip("no links here:", err)
	}
	var in string
	makeProbe = func(folder string) (*os.File, error) { in = folder; return wasMade(folder) }
	err := Writable(link)
	if runtime.GOOS == "windows" { // the relay may refuse a link there
		return
	}
	if want, bad := filepath.EvalSymlinks(other); err != nil || bad != nil || in != want {
		t.Errorf("looked in %s, want %s: %v", in, want, errors.Join(err, bad))
	}
}

// Some file systems refuse even an empty file when they are full. A folder that is closed to this user says nothing about room.
func TestWritableWithoutAProbe(t *testing.T) {
	was := makeProbe
	t.Cleanup(func() { makeProbe = was })
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	full := errors.New("no space left on device")
	for why, want := range map[error]error{full: ErrNoRoom, os.ErrPermission: ErrRoomUnknown} {
		makeProbe = func(folder string) (*os.File, error) {
			return nil, &os.PathError{Op: "open", Path: filepath.Join(folder, ".besfort-1"), Err: why}
		}
		if err := Writable(path); !errors.Is(err, want) || strings.Contains(err.Error(), ".besfort-") {
			t.Errorf("%v: %v", why, err)
		}
	}
}
