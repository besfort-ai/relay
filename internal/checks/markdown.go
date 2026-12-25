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

// addresses finds where a program would begin a link to a web address that stands alone in a text.
var addresses = regexp.MustCompile(`://|(?i:www)\.`)

// InMarkdown is for a text that can hold a name from a device. In a report for people it stays on
// its line, every sign in it shows as it is, and most programs make no link of a web address in it: somebody
// else can have written the name. Programs built on remark still make one.
func InMarkdown(s string) string {
	s = signs.ReplaceAllStringFunc(oneLine.Replace(s), func(found string) string {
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
	return addresses.ReplaceAllStringFunc(s, func(found string) string {
		last := len(found) - 1
		return found[:last] + fmt.Sprintf("&#%d;", found[last])
	})
}
