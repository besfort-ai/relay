// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if v, err := r.Resolve(ctx, "systemd:fortigate-fw1"); err != nil || v != "xyz" {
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
	if _, err := r.Resolve(ctx, "systemd:"+token); err == nil || !strings.Contains(err.Error(), filepath.Join(unreadable, "NAME")) {
		t.Errorf("the error does not say where the relay looked: %v", err)
	}
}
