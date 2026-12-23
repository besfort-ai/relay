// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import (
	"math"
	"os"

	"golang.org/x/sys/windows"
)

// Windows keeps others from reading what is locked, so the lock is on a byte far behind the end.
func place() *windows.Overlapped { return &windows.Overlapped{OffsetHigh: math.MaxInt32} }

// lock waits until no other relay program writes to the file.
func lock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, place())
}

func unlock(f *os.File) { _ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, place()) }
