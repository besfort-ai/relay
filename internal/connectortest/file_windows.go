// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"fmt"
	"os/exec"

	"golang.org/x/sys/windows"
)

// closeFile takes the rights that a file in a normal profile has for its person. An Administrator's relay
// takes no certificate authority that a person can change.
func closeFile(path string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil // nothing is checked then, and the test itself could not read the file any more
	}
	if out, err := exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F").CombinedOutput(); err != nil { //nolint:gosec // a file of the test
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}
