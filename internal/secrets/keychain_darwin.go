// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build darwin

package secrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// KeychainService is the Keychain service name the relay's items use.
const KeychainService = "besfort"

// keychainStore reads generic passwords from the macOS login Keychain with
// /usr/bin/security. The secret is never passed on a command line.
type keychainStore struct{}

func (keychainStore) Get(ctx context.Context, key string) (string, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", KeychainService, "-a", key, "-w") //nolint:gosec // G204: runs the fixed macOS security tool; arguments are separate argv entries, no shell
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if strings.Contains(errb.String(), "could not be found") {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("keychain: %s", strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Set adds or updates the item. /usr/bin/security asks for the secret itself
// on the terminal when -w is the last option, so it never shows up in ps.
func (keychainStore) Set(ctx context.Context, key, value string) error {
	if value != "" {
		return errors.New("keychain: the secret is typed at the prompt of /usr/bin/security, not passed in")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "add-generic-password", "-U", "-s", KeychainService, "-a", key, "-l", "Besfort relay: "+key, "-w") //nolint:gosec // G204: runs the fixed macOS security tool; arguments are separate argv entries, no shell
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	return cmd.Run()
}
