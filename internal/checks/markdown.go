// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import "strings"

var inMarkdown = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\u2028", " ", "\u2029", " ", "<", "&lt;", "](", "]&#40;")

// InMarkdown is for a text that can hold a name from a device. In a report for people it stays on
// its line, and shows as text.
func InMarkdown(s string) string { return inMarkdown.Replace(s) }
