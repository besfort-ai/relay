// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"regexp"
	"strings"
)

// signs finds what can mean something in Markdown. Words come first and stay as they are, also with a
// sign inside that means nothing there, such as Web_ports and CORP\admin.
var signs = regexp.MustCompile(`\\?[\pL\pN]+(?:[_\\][\pL\pN]+)*|[*~<_\x60\\]|&#|&[A-Za-z][A-Za-z0-9]*;|\]\(`)

// InMarkdown is for a text that can hold a name from a device. In a report for people it stays on
// its line, and every sign in it shows as it is.
func InMarkdown(s string) string {
	return signs.ReplaceAllStringFunc(oneLine.Replace(s), func(found string) string {
		switch {
		case found == "<":
			return "&lt;"
		case found == "](":
			return "]&#40;"
		case len(found) == 1 && strings.Contains("*~_`\\", found), found[0] == '&':
			return fmt.Sprintf("&#%d;", found[0]) + found[1:]
		}
		return found
	})
}
