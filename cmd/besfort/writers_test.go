// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"log"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// oneAtATime is a place to write to that notices when two write to it at the same time.
type oneAtATime struct{ inside, lines, together atomic.Int32 }

func (o *oneAtATime) Write(b []byte) (int, error) {
	if o.inside.Add(1) > 1 {
		o.together.Add(1)
	}
	time.Sleep(time.Millisecond)
	o.inside.Add(-1)
	o.lines.Add(1)
	return len(b), nil
}

// Go's network code writes its notes at any time, also while a command writes a message of its own.
func TestOneWritesAtATime(t *testing.T) {
	defer log.SetOutput(io.Discard)
	log.SetOutput(io.Discard)
	var out, errOut oneAtATime
	stop, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			default:
				log.Print("something from the network")
			}
		}
	}()
	for range 20 {
		if code := run([]string{"no-such-command"}, strings.NewReader(""), &out, &errOut); code != 2 {
			t.Errorf("exit code %d", code)
		}
	}
	close(stop)
	<-ended
	if n := errOut.together.Load(); n > 0 || errOut.lines.Load() < 40 {
		t.Errorf("%d of %d times, two wrote at once", n, errOut.lines.Load())
	}
}
