// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"cmp"
	"context"
	"regexp"
	"strings"

	"github.com/besfort-ai/relay/internal/guard"
)

// The guard takes out a whole text when a part of it looks like a secret or like an order to an
// AI. A sentence of a finding must not get lost because of a name that somebody gave a policy.
// So names from a device are marked while a sentence is made, and Sentence takes out only them.
const (
	begin = "\x01"
	end   = "\x02"
)

var (
	marks = strings.NewReplacer(begin, "", end, "")
	// The guard has to see that a name holds characters nobody sees, so they become another one.
	inName = strings.NewReplacer(begin, "\x03", end, "\x03")
	marked = regexp.MustCompile(begin + `[^` + end + `]*` + end)
)

// Name marks a name that comes from a device, for a sentence that goes through Sentence.
func Name(s string) string {
	if s == "" {
		return ""
	}
	return begin + inName.Replace(s) + end
}

// Names marks each name.
func Names(all []string) []string {
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = Name(s)
	}
	return out
}

// NoNames returns a text without the marked names.
func NoNames(s string) string { return strings.TrimSpace(marked.ReplaceAllString(s, "")) }

// Sentence returns a text without its marks. If the guard would take it out, the names it
// objects to are left out, and when that is not enough, every name is. The guard says so in the
// result, as for everything else it removes. When ctx is over first, the text comes back as it is,
// and the guard must not let it out.
func Sentence(ctx context.Context, s string) string {
	why := func(s string) string { _, reason := guard.Text(ctx, marks.Replace(s)); return reason }
	whole := why(s)
	for _, leaveOut := range []func(name string) string{
		func(string) string { return "" },
		why,
		func(name string) string { return cmp.Or(why(name), whole) },
	} {
		if out := marked.ReplaceAllStringFunc(s, func(name string) string {
			if reason := leaveOut(name); reason != "" {
				return guard.LeftOut(reason)
			}
			return name
		}); why(out) == "" {
			return marks.Replace(out)
		}
	}
	return marks.Replace(s) // no name is the reason, so the guard decides
}
