// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"strings"
	"testing"
)

func TestTooMany(t *testing.T) {
	results := func(s string) string { return `{"status":"success","results":[` + s + `]}` }
	for name, x := range map[string]struct {
		body string
		want string
	}{
		"as many entries as allowed":  {results("{}" + strings.Repeat(",{}", mostEntries-1)), ""},
		"one more":                    {results("{}" + strings.Repeat(",{}", mostEntries)), "entries"},
		"one more, with spaces":       {results("{ }" + strings.Repeat(" ,\n{ }", mostEntries)), "entries"},
		"one more after a tricky one": {results(`{"a":"]}\\\"]}\\"}` + strings.Repeat(",{}", mostEntries)), "entries"},
		// The answer, its second field and the results count as three, the entry and its list as two.
		"as many values as allowed": {results(`{"a":[0` + strings.Repeat(",0", mostValues-5) + `]}`), ""},
		"one value more":            {results(`{"a":[0` + strings.Repeat(",0", mostValues-4) + `]}`), "values"},
		// The answer and the entry are two objects.
		"as many objects as allowed": {results(`{"a":[{}` + strings.Repeat(",{}", mostObjects-3) + `]}`), ""},
		"one object more":            {results(`{"a":[{}` + strings.Repeat(",{}", mostObjects-2) + `]}`), "objects"},
		"one object more, nested":    {results(strings.Repeat(`{"a":`, mostObjects) + "0" + strings.Repeat("}", mostObjects)), "objects"},
		"empty lists":                {results(`{"a":[[]` + strings.Repeat(",[]", mostValues/2) + `]}`), "values"},
		"only text":                  {results(`{"a":"` + strings.Repeat(`,{[\"`, mostValues) + `"}`), ""},
		"ends in a text":             {`{"a":"\`, ""},
	} {
		err := tooMany([]byte(x.body))
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}
