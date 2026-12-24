// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"time"
)

// Fortinet's list of its versions, and the day it was read for the table below. The other list is
// for the models. Both open without a sign-in.
const (
	supportList   = "https://support.fortinet.com/rss/software.xml"
	supportReadOn = "2026-12-24"
	modelList     = "https://support.fortinet.com/rss/hardware.xml"
)

// supportDates has the two dates of each line of FortiOS from Fortinet's list: "End of
// Engineering Support" and "End of Support". Between them Fortinet makes only the most
// necessary fixes.
var supportDates = map[string][2]string{
	"6.0": {"2021-03-29", "2022-09-29"},
	"6.2": {"2022-03-28", "2023-09-28"},
	"6.4": {"2023-03-31", "2024-09-30"},
	"7.0": {"2024-03-30", "2025-09-30"},
	"7.2": {"2025-03-31", "2026-09-30"},
	"7.4": {"2027-05-11", "2028-11-11"},
	"7.6": {"2028-07-25", "2030-01-25"},
	"8.0": {"2029-04-21", "2030-10-21"},
}

// VersionSupport says until when Fortinet makes regular fixes for a line of FortiOS and supports it.
type VersionSupport struct {
	FixesUntil string `json:"regular_fixes_until"` // a day, or "not known"
	Until      string `json:"support_until"`       // a day, or "not known"
	Note       string `json:"note"`
}

// SupportOf looks up the version that a FortiGate names in its answers.
func SupportOf(version string, now time.Time) VersionSupport {
	const unknown = "not known"
	m := versionText.FindStringSubmatch(version)
	if m == nil {
		return VersionSupport{unknown, unknown, "The relay can't tell which FortiOS version this is, so it can't say how long Fortinet supports it. Fortinet's list: " + supportList}
	}
	line := m[1]
	dates, ok := supportDates[line]
	if !ok {
		return VersionSupport{unknown, unknown, fmt.Sprintf("The relay has no support dates for FortiOS %s. Fortinet's list: %s", line, supportList)}
	}
	const exceptions = "A special contract with Fortinet, or a model that can't run a newer line, can have a later date."
	var s string
	// Days in this form sort like the dates they name, and the last day still counts.
	switch today := now.UTC().Format(time.DateOnly); {
	case today <= dates[0]:
		s = fmt.Sprintf("By Fortinet's list, FortiOS %s gets regular fixes until %s and is supported until %s.", line, dates[0], dates[1])
	case today <= dates[1]:
		s = fmt.Sprintf("By Fortinet's list, regular fixes for FortiOS %s ended on %s. Until %s it gets only the most necessary ones. %s", line, dates[0], dates[1], exceptions)
	default:
		s = fmt.Sprintf("By Fortinet's list, support for FortiOS %s ended on %s. Since then Fortinet promises no more fixes, also none for security. %s", line, dates[1], exceptions)
	}
	return VersionSupport{dates[0], dates[1], fmt.Sprintf("%s These dates are for FortiOS. The support for the model itself can end earlier, and the relay doesn't check that. Fortinet's list of models: %s "+
		"The relay also doesn't know whether a newer %s version is out. The dates were read on %s, and Fortinet can have changed them since. Its list: %s", s, modelList, line, supportReadOn, supportList)}
}
