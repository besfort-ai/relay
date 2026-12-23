// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package crash_test

import (
	"errors"
	"regexp"
	"testing"

	"github.com/besfort-ai/relay/internal/crash"
)

func TestWhere(t *testing.T) {
	var none []int
	var nobody *struct{ name string }
	for want, crashes := range map[string]func(){
		`^string at crash/crash_test\.go:\d+$`:                func() { panic("password=hunter2hunter2") },
		`^\*errors\.errorString at crash/crash_test\.go:\d+$`: func() { panic(errors.New("hunter2hunter2")) },
		`^runtime\.\w+ at crash/crash_test\.go:\d+$`:          func() { none[len(none)]++ },
		`^runtime\.\w+ at crash/crash_test\.go:\d+ *$`:        func() { nobody.name = "" },
	} {
		func() {
			defer func() {
				if got := crash.Where(recover()); !regexp.MustCompile(want).MatchString(got) {
					t.Errorf("%q, want %s", got, want)
				}
			}()
			crashes()
		}()
	}
}
