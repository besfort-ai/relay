// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestACallForSomeDevices(t *testing.T) {
	s, got := newSite(t), make(chan Call, 1)
	s.relay(t, func(r *Relay) {
		r.Limits = true
		r.Run = func(_ context.Context, c Call) Result {
			got <- c
			device := strings.Trim(string(c.Args), `"`)
			if len(device) == MaxArgs-2 {
				device = ""
			}
			return Result{Texts: []string{"ok"}, Device: device}
		}
	})
	c := s.next(t)
	if !c.Limits {
		t.Fatal("the server doesn't know that the relay keeps to some devices")
	}
	many := make([]string, MaxDevices) // the longest call there is
	for i := range many {
		many[i] = strings.Repeat("\U0001F600", maxName-3) + fmt.Sprintf("%03d", i)
	}
	for name, x := range map[string]struct {
		only   []string
		device string
		want   error
	}{
		"every device":        {nil, "fw", nil},
		"one":                 {[]string{"fw", "sw"}, "sw", nil},
		"another":             {[]string{"fw"}, "sw", ErrOtherDevice},
		"none":                {[]string{}, "sw", ErrOtherDevice},
		"none and no device":  {[]string{}, "", nil},
		"as many as possible": {many, many[7], nil},
	} {
		res, err := c.Call(t.Context(), Call{Tool: "echo", Args: json.RawMessage(`"` + x.device + `"`), Person: alice, Connection: claude, Only: x.only})
		if !errors.Is(err, x.want) || x.want != nil && (len(res.Texts) != 0 || res.Device != "") {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
		if c := soon(t, got); !slices.Equal(c.Only, x.only) || (c.Only == nil) != (x.only == nil) {
			t.Errorf("%s: the relay hears %d names (nil: %v)", name, len(c.Only), c.Only == nil)
		}
	}
	args := json.RawMessage(`"` + strings.Repeat("x", MaxArgs-2) + `"`)
	if _, err := c.Call(t.Context(), Call{Tool: "echo", Args: args, Person: alice, Connection: claude, Only: many}); err != nil {
		t.Errorf("the longest arguments and the longest list: %v", err)
	}
	soon(t, got)
	for name, only := range map[string][]string{"too many": append(many, "one more"), "no name": {""}, "a long name": {strings.Repeat("x", maxName+1)}} {
		if _, err := c.Call(t.Context(), Call{Tool: "echo", Person: alice, Connection: claude, Only: only}); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(got) != 0 || len(s.gone) != 0 {
		t.Error("a call that is not valid reached the relay, or ended the connection")
	}
}

// An older relay doesn't know the list and would answer for every device.
func TestAnOlderRelayGetsNoCallForSomeDevices(t *testing.T) {
	heard := make(chan error, 2) // it has to be refused here: a really old relay would answer
	x, c := newSite(t).calls(t, func(r *Relay) { r.Refused = func(_ Call, why error) { heard <- why } })
	for _, only := range [][]string{{}, {"fw"}} {
		if _, err := c.Call(t.Context(), Call{Tool: "echo", Person: alice, Connection: claude, Only: only}); !errors.Is(err, ErrOldRelay) {
			t.Errorf("%v: %v", only, err)
		}
	}
	if _, err := call(c, t.Context(), "echo", ""); err != nil || x.runs.Load() != 1 || len(heard) != 0 {
		t.Errorf("a call for every device: %v, %d calls, and %d for some devices reached the relay", err, x.runs.Load(), len(heard))
	}
}

// A relay that can't keep to some devices refuses, also when the server sends such a call.
func TestARelayThatKeepsNoLimitRefuses(t *testing.T) {
	x := &tools{ended: make(chan error, 1)}
	server, _, refused := answering(t, t.Context(), fast, x.run)
	if err := server.send(t.Context(), message{Kind: kindCall, ID: 1, Tool: "echo", LimitMS: time.Second.Milliseconds(), Person: &alice, Connection: &claude, Only: nameList{"fw"}}); err != nil {
		t.Fatal(err)
	}
	if m := server.want(t, kindError); !errors.Is(errorOf(m.Reason), ErrOldRelay) || x.runs.Load() != 0 {
		t.Errorf("%+v, %d calls", m, x.runs.Load())
	}
	if why := soon(t, refused); !errors.Is(why, ErrOldRelay) {
		t.Errorf("the audit file hears %v", why)
	}
}

// null would mean every device, so it ends the connection like any other list that can't be read.
func TestAListOfDevicesIsNeverNull(t *testing.T) {
	for list, want := range map[string]bool{`["fw"]`: true, `[]`: true, `null`: false, ` null `: false, `["fw"],"only":null`: false, `[null]`: false, `"fw"`: false, `{}`: false} {
		m, err := parse([]byte(`{"kind":"call","id":1,"tool":"echo","args":{},"limit_ms":1000,"person":{"id":"p","name":"Alice"},"connection":{"id":"c","name":"Claude"},"only":` + list + `}`))
		if (err == nil) != want || want && m.call().Only == nil {
			t.Errorf("%s: %v, %v", list, m.Only, err)
		}
	}
}

// The relay hears that a person wants to see what a finding is about. Without it the message is the
// same as before.
func TestACallThatAsksForTheObjects(t *testing.T) {
	s, got := newSite(t), make(chan Call, 1)
	s.relay(t, func(r *Relay) {
		r.Run = func(_ context.Context, c Call) Result { got <- c; return Result{Texts: []string{"ok"}} }
	})
	c := s.next(t)
	for _, objects := range []bool{true, false} {
		if _, err := c.Call(t.Context(), Call{Tool: "echo", Person: alice, Connection: claude, Objects: objects}); err != nil {
			t.Fatal(err)
		}
		if c := soon(t, got); c.Objects != objects {
			t.Errorf("asked with %v, and the relay hears %v", objects, c.Objects)
		}
		if data, err := encode(message{Kind: kindCall, ID: 1, Objects: objects}); err != nil || strings.Contains(string(data), "objects") != objects {
			t.Errorf("%v: %s, %v", objects, data, err)
		}
	}
}
