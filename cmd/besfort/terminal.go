// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"io"

	"github.com/besfort-ai/relay/internal/guard"
)

// shown is a device's text for the terminal: checked like every result, and on
// one line, so that it can't look like a line of the relay.
func shown(s string) string {
	s, _ = guard.Line(s)
	return s
}

// shownError is shown for an error, because an error can quote the device.
func shownError(err error) error {
	msg, _ := guard.Error(err)
	return errors.New(msg)
}

// plainWriter leaves out characters that a terminal obeys or does not show. A
// device's text is already without them, so nothing changes it after its check.
// This is for everything else, such as a file name in an error.
type plainWriter struct{ out io.Writer }

func (p plainWriter) Write(b []byte) (int, error) {
	if _, err := io.WriteString(p.out, guard.Visible(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}
