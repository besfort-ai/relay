// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// A row of groups, each in the next one, is as long as the relay reads groups. The last three contain each other.
func TestCirclesInALongRow(t *testing.T) {
	row := func() (map[string]*nestedGroup, []string) {
		all, order := map[string]*nestedGroup{}, make([]string, manyInARow)
		for i := range order {
			order[i] = strconv.Itoa(i)
			all[order[i]] = &nestedGroup{name: order[i], in: []string{strconv.Itoa(i + 1)}}
		}
		all[order[manyInARow-1]].in = []string{order[manyInARow-3]}
		return all, order
	}
	all, order := row()
	start := time.Now()
	circles, err := inCircles(t.Context(), all, order)
	if err != nil || len(circles) != 1 || len(circles[0]) != 3 {
		t.Errorf("%d circles, %v", len(circles), err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("it took %v", took)
	}

	over, stop := context.WithCancel(t.Context())
	stop()
	all, order = row()
	if circles, err := inCircles(over, all, order); err == nil || circles != nil || all[order[0]].number != 0 {
		t.Errorf("it went on after the end: %d circles, %v", len(circles), err)
	}
}

const manyInARow = 150_000
