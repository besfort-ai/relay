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
)

// FileFolder is where the secrets lie that a container gets as files, each named like its file.
// Docker and Podman put them there. Another folder stands in BESFORT_SECRETS.
func FileFolder() string {
	if dir := os.Getenv("BESFORT_SECRETS"); dir != "" {
		return dir
	}
	return "/run/secrets"
}

// fileStore reads files that nothing encrypts. It writes only the relay's own key, and only when
// a person asks for it.
type fileStore struct{}

func (fileStore) path(key string) (string, error) {
	if !keyRE.MatchString(key) {
		return "", errBadKey
	}
	return filepath.Join(FileFolder(), key), nil
}

func (s fileStore) Get(_ context.Context, key string) (string, error) {
	path, err := s.path(key)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", hideName(err, key)
	}
	if ownKey(key) && info.Mode().Perm()&0o007 != 0 && runtime.GOOS != "windows" {
		return "", fmt.Errorf("everybody on this computer can open the file with the relay's own key in %s. Take that right away, for example with chmod 600", FileFolder())
	}
	b, err := os.ReadFile(path)
	return string(b), hideName(err, key)
}

func (s fileStore) Has(_ context.Context, key string) (bool, error) {
	path, err := s.path(key)
	if err != nil {
		return false, err
	}
	there, err := exists(path)
	return there, hideName(err, key)
}

// Set writes only into a folder that is there and closed. The folder of a container that nobody
// mounted is gone with the container, and the key with it.
func (s fileStore) Set(_ context.Context, key, value string) error {
	path, err := s.path(key)
	if err != nil {
		return err
	}
	dir := FileFolder()
	switch info, err := os.Stat(dir); {
	case runtime.GOOS == "windows":
		return ErrUnsupported // the rights of a file say nothing there
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("the folder %s is not there: mount one", dir)
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s is not a folder", dir)
	case info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("others on this computer can open the folder %s. Close it first, with chmod 700", dir)
	}
	f, err := os.CreateTemp(dir, ".new-*") // only its owner can open it
	if err != nil {
		return err
	}
	_, err = f.WriteString(value)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(hideName(err, key), os.Remove(f.Name()))
	}
	return nil
}

func (s fileStore) Delete(_ context.Context, key string) error {
	path, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return hideName(err, key)
	}
	return nil
}

func ownKey(key string) bool {
	key = strings.ToLower(key)
	return key == RelayKey || strings.HasPrefix(key, RelayKey+"-")
}
