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
	"regexp"
	"strings"
	"time"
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
		return "", fmt.Errorf("keychain: %s", strings.ReplaceAll(strings.TrimSpace(errb.String()), key, "NAME"))
	}
	return out.String(), nil
}

// Stored is when the entry was changed last. Without -w, security doesn't print the secret.
func (keychainStore) Stored(ctx context.Context, key string) (time.Time, error) {
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", KeychainService, "-a", key).Output() //nolint:gosec // G204: runs the fixed macOS security tool; arguments are separate argv entries, no shell
	if err != nil {
		return time.Time{}, err
	}
	return changed(out)
}

// Set adds or updates the item. /usr/bin/security asks for the secret itself
// on the terminal when -w is the last option, so it never shows up in ps.
func (keychainStore) Set(ctx context.Context, key, value string) error {
	if value != "" {
		return setKeychain(ctx, key, value)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "add-generic-password", "-U", "-s", KeychainService, "-a", key, "-l", "Besfort relay: "+key, "-w") //nolint:gosec // G204: runs the fixed macOS security tool; arguments are separate argv entries, no shell
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr
	return cmd.Run()
}

// plainRE keeps a value from ending the line or the quotes in setKeychain.
var plainRE = regexp.MustCompile(`^[A-Za-z0-9+/=._-]+$`)

// setKeychain hands the value over on stdin: other programs can read arguments.
func setKeychain(ctx context.Context, key, value string) error {
	if !keyRE.MatchString(key) || !plainRE.MatchString(value) {
		return errors.New("keychain: this value cannot be stored without the prompt")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -l \"Besfort relay: %s\" -w \"%s\"\n", KeychainService, key, key, value))
	// What security says can repeat the line, so it goes nowhere.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: the secret was not stored: %w", err)
	}
	// In this mode security ends without an error even if the command failed.
	if got, err := (keychainStore{}).Get(ctx, key); err != nil || strings.TrimRight(got, "\r\n") != value {
		return errors.New("keychain: the secret was not stored; is the keychain locked?")
	}
	return nil
}

func (s keychainStore) Has(ctx context.Context, key string) (bool, error) {
	_, err := s.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (s keychainStore) Delete(ctx context.Context, key string) error {
	if found, err := s.Has(ctx, key); err == nil && !found {
		return nil
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "delete-generic-password", "-s", KeychainService, "-a", key) //nolint:gosec // G204: runs the fixed macOS security tool; arguments are separate argv entries, no shell
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain: the secret was not deleted: %w", err)
	}
	return nil
}
