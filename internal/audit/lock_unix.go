// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build unix

package audit

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const appendFlag = os.O_APPEND

// write adds a line at the end of the file, which is at size.
func write(f *os.File, line []byte, _ int64) error {
	_, err := f.Write(line)
	return err
}

// lock waits until no other relay program writes to the file.
func lock(f *os.File) error {
	for {
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func unlock(f *os.File) { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }
