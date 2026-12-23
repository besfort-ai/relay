// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"encoding/json"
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
