// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"regexp"
	"time"
)

// changedRE is the line in which macOS says when an entry of the keychain was changed last, for
// example  "mdat"<timedate>=0x32303236313232345A00  "20261224162012Z\000"
var changedRE = regexp.MustCompile(`(?m)^\s*"mdat"<timedate>=.*"(\d{14})Z`)

// changed reads that date from what the security tool prints about an entry.
func changed(out []byte) (time.Time, error) {
	m := changedRE.FindSubmatch(out)
	if m == nil {
		return time.Time{}, errors.New("keychain: no date")
	}
	return time.Parse("20060102150405", string(m[1]))
}
