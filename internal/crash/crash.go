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
// "runtime.boundsError at fortigate/client.go:120". When it happened in a package of somebody else,
// also the place of ours that called it: "string at big/natdiv.go:520, called at
// fortigate/client.go:120". The text of a crash can quote a device or the arguments of a call, so
// it stays out. Call it in the deferred function that recovers.
func Where(v any) string {
	if e, ok := v.(*Error); ok { // the caller of a connector passes it on
		return e.Place
	}
	where := ""
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for panicking := false; ; {
		f, more := frames.Next()
		if panicking && !strings.HasPrefix(f.Function, "runtime.") {
			place := filepath.Base(filepath.Dir(f.File)) + "/" + filepath.Base(f.File) + ":" + strconv.Itoa(f.Line)
			ours := strings.HasPrefix(f.Function, "github.com/besfort-ai/") || strings.HasPrefix(f.Function, "main.")
			switch {
			case where == "":
				where = place
			case ours:
				where += ", called at " + place
			}
			if ours {
				break
			}
		}
		panicking = panicking || f.Function == "runtime.gopanic"
		if !more {
			break
		}
	}
	if where == "" {
		where = "an unknown place"
	}
	return fmt.Sprintf("%T at %s", v, where)
}

// Error is a crash that a connector caught itself, because it happened beside its caller. The
// caller finds the place in it and writes it to the log.
type Error struct{ Place string }

func (*Error) Error() string { return "the check crashed" }
