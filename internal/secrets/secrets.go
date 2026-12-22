// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package secrets resolves device credentials on the relay's own machine.
// Credentials never leave the customer network and never reach the model.
//
// A credential reference in the config names a backend and a key:
//
//	env:BESFORT_FGT_TOKEN       environment variable (tests and quick trials)
//	keychain:fortigate-fw1      macOS Keychain, service "besfort"
//	systemd:fortigate-fw1       systemd credential (LoadCredentialEncrypted=)
//	dpapi:fortigate-fw1         Windows DPAPI file, machine scope
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Store resolves one kind of credential reference.
type Store interface {
	// Get returns the secret stored under key.
	Get(ctx context.Context, key string) (string, error)
}

// Setter is a store that can save a secret.
type Setter interface {
	Set(ctx context.Context, key, value string) error
}

// Keeper is a store the relay can keep its own key in.
type Keeper interface {
	Store
	Setter
	// Has reports whether there is a secret under key.
	Has(ctx context.Context, key string) (bool, error)
	// Delete deletes a secret. Deleting one that is not there is no error.
	Delete(ctx context.Context, key string) error
}

// ErrNotFound means the backend has no secret under that key.
var ErrNotFound = errors.New("secret not found")

// ErrUnsupported means the backend does not exist on this operating system.
var ErrUnsupported = errors.New("secret backend not available on this system")

var keyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Resolver maps backend names to stores.
type Resolver struct {
	stores map[string]Store
}

// NewResolver returns a resolver with the backends of this operating system.
func NewResolver() *Resolver {
	return &Resolver{stores: map[string]Store{
		"env":      envStore{},
		"keychain": keychainStore{},
		"systemd":  systemdStore{},
		"dpapi":    dpapiStore{dir: DefaultDPAPIDir()},
	}}
}

// With replaces or adds a backend. Used by tests.
func (r *Resolver) With(name string, s Store) *Resolver {
	r.stores[name] = s
	return r
}

// Parse splits "backend:key" and checks both parts.
func Parse(ref string) (backend, key string, err error) {
	backend, key, ok := strings.Cut(ref, ":")
	if !ok || backend == "" || key == "" {
		return "", "", fmt.Errorf("credential %q must look like backend:key, for example keychain:fortigate-fw1", ref)
	}
	if !keyRE.MatchString(key) {
		return "", "", fmt.Errorf("credential key %q may hold only letters, digits, dot, dash and underscore", key)
	}
	return backend, key, nil
}

// Resolve returns the secret a reference points to.
func (r *Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	backend, key, err := Parse(ref)
	if err != nil {
		return "", err
	}
	s, ok := r.stores[backend]
	if !ok {
		return "", fmt.Errorf("credential %q: unknown backend %q", ref, backend)
	}
	v, err := s.Get(ctx, key)
	if err != nil {
		return "", fmt.Errorf("credential %q: %w", ref, err)
	}
	v = strings.TrimRight(v, "\r\n")
	if v == "" {
		return "", fmt.Errorf("credential %q is empty", ref)
	}
	return v, nil
}

// Store returns the backend with that name.
func (r *Resolver) Store(backend string) (Store, bool) {
	s, ok := r.stores[backend]
	return s, ok
}

// exists is Has for a store that keeps every secret in a file.
func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

type envStore struct{}

func (envStore) Get(_ context.Context, key string) (string, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// systemdStore reads credentials systemd passes to the service, decrypted, in
// $CREDENTIALS_DIRECTORY. Encrypt them with systemd-creds (TPM-bound where present).
type systemdStore struct{}

func (systemdStore) Get(_ context.Context, key string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", errors.New("CREDENTIALS_DIRECTORY is not set; run the relay as a systemd service with LoadCredentialEncrypted=")
	}
	if !keyRE.MatchString(key) || !filepath.IsLocal(key) {
		return "", fmt.Errorf("bad credential key %q", key)
	}
	b, err := os.ReadFile(filepath.Join(dir, key)) //nolint:gosec // key is checked above: one plain file name

	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	return string(b), err
}
