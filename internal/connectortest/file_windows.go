// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"fmt"
	"os/exec"

	"golang.org/x/sys/windows"
)

// closeFile gives a file to the Administrators and takes the rights that it has from its folder. An
// Administrator's relay takes no certificate authority that a person owns or can change, and a new file
// can belong to the person also when they run the test as Administrator.
func closeFile(path string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil // nothing is checked then, and the test itself could not read the file any more
	}
	for _, change := range [][]string{
		{"/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F"},
		{"/setowner", "*S-1-5-32-544"},
	} {
		if out, err := exec.Command("icacls", append([]string{path}, change...)...).CombinedOutput(); err != nil { //nolint:gosec // a file of the test
			return fmt.Errorf("icacls %s: %w: %s", change[0], err, out)
		}
	}
	return nil
}
