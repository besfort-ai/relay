// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret_test

import (
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/secret"
	"github.com/besfort-ai/relay/pkg/secret/secrettest"
)

func TestField(t *testing.T) {
	for _, f := range secrettest.Fields {
		for _, name := range []string{f, strings.ToUpper(f[:1]) + f[1:], "x_" + f, f + "_2"} {
			if !secret.Field(name) {
				t.Errorf("a field called %q can hold a secret", name)
			}
		}
	}
	for _, f := range secrettest.HarmlessFields {
		if secret.Field(f) {
			t.Errorf("a field called %q holds no secret", f)
		}
	}
}

func TestText(t *testing.T) {
	for _, s := range secrettest.Texts {
		for _, in := range []string{s, "Policy 7 (" + s + ")", "x\n" + s + "\ny", strings.ReplaceAll(s, " ", "  ")} {
			got := secret.Hide(in, secret.RemovedByRelay)
			if !secret.In(in) || strings.Contains(got, "canary") || !strings.Contains(got, secret.RemovedByRelay) {
				t.Errorf("%q becomes %q", in, got)
			}
			if secret.In(got) || secret.Hide(got, secret.RemovedByRelay) != got {
				t.Errorf("%q becomes %q, and that would change again", in, got)
			}
		}
	}
	// The quick look behind a name does not go this far.
	if far := "password" + strings.Repeat(" ", 200) + "= canary1"; !secret.In(far) {
		t.Errorf("a secret far behind its name stays: %q", far)
	}
	// Signs of an address, or brackets, over and over: each could be the start of a name.
	for _, s := range []string{"%5D", "%255D", "%2525252525255D", "a%5D", "a]", `a\`} {
		begin := time.Now()
		if secret.In(strings.Repeat(s, 256<<10/len(s))); time.Since(begin) > 30*time.Second {
			t.Errorf("%q over and over takes %s", s, time.Since(begin))
		}
	}
	for _, s := range secrettest.Forms {
		if !secret.In(s) || secret.In(secret.Hide(s, secret.RemovedByServer)) {
			t.Errorf("%q stays: %q", s, secret.Hide(s, secret.RemovedByServer))
		}
	}
	for _, s := range secrettest.HarmlessTexts {
		for _, in := range []string{s, "Policy 7 (" + s + ")"} {
			if got := secret.Hide(in, "GONE"); secret.In(in) || got != in {
				t.Errorf("%q becomes %q, but holds no secret", in, got)
			}
		}
	}
}
