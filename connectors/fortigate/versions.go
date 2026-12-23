// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The relay is made for this line of FortiOS, and these versions of it were read on a real
// device. docs/real-device-tests.md has the tests. Nothing else in the code names a version.
const madeFor = "7.4"

var testedOn = []string{"7.4.14"}

var versionText = regexp.MustCompile(`^v?(\d{1,3}\.\d{1,3})\.(\d{1,3})$`)

// VersionNote says what a person has to know about the version a FortiGate names in its
// answers. It is empty for a tested one.
func VersionNote(version string) string {
	tested := strings.Join(testedOn, ", ")
	m := versionText.FindStringSubmatch(version)
	switch {
	case m == nil && version != "":
		return fmt.Sprintf("The FortiGate names its FortiOS version in a way that this relay can't read. The relay is made for %s and tested on %s. Values can be missing or wrong, so compare them with the firewall.", madeFor, tested)
	case m == nil:
		return fmt.Sprintf("The FortiGate does not name its FortiOS version. This relay is made for %s and tested on %s. Values can be missing or wrong, so compare them with the firewall.", madeFor, tested)
	case slices.Contains(testedOn, m[1]+"."+m[2]):
		return ""
	case m[1] == madeFor:
		return fmt.Sprintf("This relay is made for FortiOS %s and tested on %s. This FortiGate has %s.%s.", madeFor, tested, m[1], m[2])
	}
	return fmt.Sprintf("FortiOS %s.%s is untested with this relay, which is made for %s and tested on %s. Values can be missing or wrong, so compare them with the firewall.", m[1], m[2], madeFor, tested)
}

// older compares two lines of FortiOS, such as 7.2 and 7.4.
func older(a, b string) bool {
	number := func(s string) int {
		major, minor, _ := strings.Cut(s, ".")
		x, _ := strconv.Atoi(major)
		y, _ := strconv.Atoi(minor)
		return x*1000 + y
	}
	return number(a) < number(b)
}
