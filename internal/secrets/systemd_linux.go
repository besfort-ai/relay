// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// credstore is where systemd looks for LoadCredentialEncrypted= by itself.
const credstore = "/etc/credstore.encrypted" //nolint:gosec // a folder, not a credential

func (s systemdStore) Set(ctx context.Context, key, value string) error {
	if value == "" {
		return errors.New("systemd: empty secret")
	}
	if !keyRE.MatchString(key) {
		return errBadKey
	}
	if os.Geteuid() != 0 {
		return errors.New("systemd: only root can store credentials, so run this with sudo")
	}
	if err := os.MkdirAll(credstore, 0o700); err != nil {
		return err
	}
	path := filepath.Join(credstore, key)
	cmd := exec.CommandContext(ctx, "systemd-creds", "encrypt", "--name="+key, "-", path) //nolint:gosec // G204: a fixed program; the key is checked above and is its own argument, no shell
	cmd.Stdin = strings.NewReader(value)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd: systemd-creds did not store the secret (it needs systemd 251 or newer): %w", err)
	}
	return hideName(os.Chmod(path, 0o600), key)
}

// Has looks at the stored file, because Get only works inside the service.
func (s systemdStore) Has(_ context.Context, key string) (bool, error) {
	there, err := exists(filepath.Join(credstore, key))
	return there, hideName(err, key)
}

func (s systemdStore) Delete(_ context.Context, key string) error {
	if !keyRE.MatchString(key) {
		return errBadKey
	}
	err := os.Remove(filepath.Join(credstore, key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return hideName(err, key)
}
