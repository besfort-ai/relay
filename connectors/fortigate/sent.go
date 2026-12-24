// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"encoding/json"
	"slices"
)

// entry is one entry of an answer. all has every field the FortiGate sent, also those that
// the relay doesn't know.
type entry[T any] struct {
	raw T
	all map[string]any
}

func (e *entry[T]) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &e.raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(&e.all)
}

// without is notSent for lists of names. An entry without its name counts too, because nobody
// knows then what the list holds.
func (e *entry[T]) without(fields ...string) []string { return e.lacks("name", fields...) }

// lacks is without for lists whose entries have their value in another field than name.
func (e *entry[T]) lacks(key string, fields ...string) (out []string) {
	for _, f := range fields {
		list, _ := e.all[f].([]any)
		if e.all[f] == nil || slices.ContainsFunc(list, func(x any) bool {
			o, ok := x.(map[string]any)
			return ok && (o[key] == nil || o[key] == "")
		}) {
			out = append(out, f)
		}
	}
	return out
}

// nameless reports whether an entry of the list has no name.
func (e *entry[T]) nameless(list string) bool { return e.all[list] != nil && e.without(list) != nil }

// known is nil for a value that the FortiGate left out, so that no answer shows a made-up one.
func known[V any](v V, field string, notSent []string) *V {
	if slices.Contains(notSent, field) {
		return nil
	}
	return &v
}

// notSent returns those of the fields that the FortiGate left out.
func (e *entry[T]) notSent(fields ...string) (out []string) {
	for _, f := range fields {
		if e.all[f] == nil { // null is no value either
			out = append(out, f)
		}
	}
	return out
}
