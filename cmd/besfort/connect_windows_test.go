// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/internal/connectortest"
	"github.com/besfort-ai/relay/internal/secrets"
)

// An Administrator gets no certificate authority that others can change.
func TestAuthorityThatOthersCanChange(t *testing.T) {
	if admin, err := connectortest.IsAdmin(); err != nil || !admin {
		t.Skip("only for Administrators", err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := authority(path); errors.Is(err, secrets.ErrForeign) {
		t.Errorf("a file of my own: %v", err)
	}
	if out, err := exec.Command("icacls", path, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := authority(path); !errors.Is(err, secrets.ErrForeign) || !strings.Contains(err.Error(), "copy it under a new name") {
		t.Errorf("a file that others can change: %v", err)
	}
}
