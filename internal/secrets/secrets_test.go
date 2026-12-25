// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnvAndSystemd(t *testing.T) {
	ctx := context.Background()
	r := NewResolver()
	t.Setenv("BESFORT_TEST_TOKEN", "abc\n")
	if v, err := r.Resolve(ctx, "env:BESFORT_TEST_TOKEN"); err != nil || v != "abc" {
		t.Fatalf("env = %q, %v", v, err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "fortigate-fw1"), []byte("xyz"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if v, err := r.Resolve(ctx, "systemd:fortigate-fw1"); runtime.GOOS == "linux" && (err != nil || v != "xyz") {
		t.Fatalf("systemd = %q, %v", v, err)
	}
	t.Setenv("BESFORT_EMPTY", "")
	for _, bad := range []string{"env:MISSING_VAR_123", "nope:some-name", "env", "env:../../etc/passwd", "systemd:not-there", "env:BESFORT_EMPTY"} {
		_, name, _ := strings.Cut(bad, ":")
		if _, err := r.Resolve(ctx, bad); err == nil || name != "" && strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	// Somebody put the token itself into the config. The error must not show it, also not in the
	// path of a file that can't be read: here it is a folder.
	const token = "Qh7dkq93nzmp05tbx4"
	unreadable := t.TempDir()
	if err := os.Mkdir(filepath.Join(unreadable, token), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{dir, unreadable} {
		t.Setenv("CREDENTIALS_DIRECTORY", folder)
		for _, bad := range []string{"%s", "%s:x", "x:%s", "env:%s", "env:%s!", "systemd:%s", "systemd:..%s"} {
			if _, err := r.Resolve(ctx, fmt.Sprintf(bad, token)); err == nil || strings.Contains(err.Error(), token) {
				t.Errorf("credential like %s: %v", bad, err)
			}
		}
	}
	if runtime.GOOS != "linux" {
		return // only Linux looks into the folder
	}
	if _, err := r.Resolve(ctx, "systemd:"+token); err == nil || !strings.Contains(err.Error(), filepath.Join(unreadable, "NAME")) {
		t.Errorf("the error does not say where the relay looked: %v", err)
	}
}

// Each system has one place of its own. The other two don't work there, and that shows without a secret.
func TestPlacesOfOtherSystems(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fw1"), []byte("xyz"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	r := NewResolver()
	for backend, system := range map[string]string{"keychain": "darwin", "dpapi": "windows", "systemd": "linux"} {
		ref := backend + ":fw1"
		if system == runtime.GOOS {
			if err := r.Check(ref); err != nil {
				t.Errorf("%s: %v", ref, err)
			}
			continue
		}
		if err := r.Check(ref); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", ref, err)
		}
		if v, err := r.Resolve(t.Context(), ref); v != "" || !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %q, %v", ref, v, err)
		}
	}
}

// datedStore says one date, or that it can't.
type datedStore struct {
	at  time.Time
	err error
}

func (datedStore) Get(context.Context, string) (string, error)         { return "x", nil }
func (s datedStore) Stored(context.Context, string) (time.Time, error) { return s.at, s.err }

func TestStored(t *testing.T) {
	june := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	r := NewResolver().With("knows", datedStore{at: june}).With("fails", datedStore{at: june, err: errors.New("no")})
	for ref, want := range map[string]time.Time{"knows:fw1": june, "fails:fw1": {}, "env:FGT_KEY": {}, "nope:fw1": {}, "fw1": {}} {
		if got := r.Stored(t.Context(), ref); !got.Equal(want) {
			t.Errorf("%s: %v, want %v", ref, got, want)
		}
	}
}

// What macOS prints about an entry, with a made-up name.
func TestDateInTheKeychain(t *testing.T) {
	const out = `keychain: "/Users/somebody/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="Besfort relay: fw1"
    "acct"<blob>="fw1"
    "cdat"<timedate>=0x32303235303130323033303430355A00  "20250102030405Z\000"
    "icmt"<blob>=<NULL>
    "mdat"<timedate>=0x32303236303630313132303030305A00  "20260601120000Z\000"
    "svce"<blob>="besfort"
`
	want := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if at, err := changed([]byte(out)); err != nil || !at.Equal(want) {
		t.Errorf("%v, %v, want %v", at, err, want)
	}
	for _, bad := range []string{"", `"mdat"<timedate>=<NULL>`, `"mdat"<timedate>="20261399999999Z\000"`} {
		if at, err := changed([]byte(bad)); err == nil || !at.IsZero() {
			t.Errorf("%q: %v, %v", bad, at, err)
		}
	}
}
