// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"testing"

	"golang.org/x/sys/windows"
)

// IsAdmin asks as the relay does whether somebody runs the tests with the rights of an Administrator.
func IsAdmin() (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	return windows.Token(0).IsMember(admins)
}

// closeFile gives a file to the Administrators and leaves rights only to them and to SYSTEM. An
// Administrator's relay takes no certificate authority that a person owns or can change.
func closeFile(t *testing.T, path string) error {
	t.Helper()
	if admin, err := IsAdmin(); err != nil || !admin {
		return err // for other people nothing is checked, and the test itself could not read the file any more
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	list, _, err := sd.DACL()
	if err != nil {
		return err
	}
	const ownerAndRights = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, ownerAndRights|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, list, nil); err != nil {
		return err
	}
	// When a test fails, this says whether the file is what it should be.
	now, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, ownerAndRights)
	t.Logf("owner and rights of the certificate: %v, %v", now, err)
	return nil
}
