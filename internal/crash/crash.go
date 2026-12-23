// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package crash describes a crash for the log without quoting anything.
package crash

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Where says for the log what kind of crash it was and where, for example
// "runtime.boundsError at fortigate/client.go:120". The text of a crash can quote a device or
// the arguments of a call, so it stays out. Call it in the deferred function that recovers.
func Where(v any) string {
	where := "an unknown place"
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for panicking := false; ; {
		f, more := frames.Next()
		inRuntime := strings.HasPrefix(f.Function, "runtime.")
		if panicking && !inRuntime {
			where = filepath.Base(filepath.Dir(f.File)) + "/" + filepath.Base(f.File) + ":" + strconv.Itoa(f.Line)
			break
		}
		panicking = panicking || f.Function == "runtime.gopanic"
		if !more {
			break
		}
	}
	return fmt.Sprintf("%T at %s", v, where)
}
