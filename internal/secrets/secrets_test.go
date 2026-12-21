// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"os"
	"path/filepath"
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
	for _, bad := range []string{"env:MISSING_VAR_123", "nope:x", "env", "env:../../etc/passwd", "systemd:missing"} {
		if _, err := r.Resolve(ctx, bad); err == nil {
			t.Errorf("%s resolved", bad)
		}
	}
	t.Setenv("BESFORT_EMPTY", "")
	if _, err := r.Resolve(ctx, "env:BESFORT_EMPTY"); err == nil {
		t.Error("empty secret accepted")
	}
}
