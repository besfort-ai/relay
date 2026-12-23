// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build windows

package secrets

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultDPAPIDir is where protected secrets live on Windows.
func DefaultDPAPIDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Besfort", "relay", "secrets")
}

// dpapiStore keeps each secret in a file protected with DPAPI in machine
// scope, so only processes on this machine can read it. The folder should be
// readable by Administrators and the relay's service account only (the MSI sets that).
type dpapiStore struct{ dir string }

var entropy = []byte("besfort/v1")

func (s dpapiStore) Get(_ context.Context, key string) (string, error) {
	blob, err := os.ReadFile(filepath.Join(s.dir, key+".dpapi"))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if len(blob) == 0 {
		return "", errors.New("dpapi: secret file is empty")
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}

func (s dpapiStore) Set(_ context.Context, key, value string) error {
	if value == "" {
		return errors.New("dpapi: empty secret")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	data := []byte(value)
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	blob := append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
	return os.WriteFile(filepath.Join(s.dir, key+".dpapi"), blob, 0o600)
}

func (s dpapiStore) Has(_ context.Context, key string) (bool, error) {
	return exists(filepath.Join(s.dir, key+".dpapi"))
}

func (s dpapiStore) Delete(_ context.Context, key string) error {
	err := os.Remove(filepath.Join(s.dir, key+".dpapi"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
