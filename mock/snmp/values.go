// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Values are all values of a simulated device, by name. As a handler they answer what an Agent
// asks, in the order that SNMP wants.
type Values map[string]Row

// Set adds a value.
func (v Values) Set(name, kind string, value any) { v[name] = Row{OID: name, Type: kind, Value: value} }

func parts(name string) []uint64 {
	var out []uint64
	for p := range strings.SplitSeq(name, ".") {
		n, _ := strconv.ParseUint(p, 10, 32)
		out = append(out, n)
	}
	return out
}

// Handler sorts the values once. Later changes to v don't reach it.
func (v Values) Handler() http.Handler {
	type entry struct {
		name []uint64
		row  Row
	}
	all := make([]entry, 0, len(v))
	for name, row := range v {
		all = append(all, entry{parts(name), row})
	}
	compare := func(a entry, name []uint64) int { return slices.Compare(a.name, name) }
	slices.SortFunc(all, func(a, b entry) int { return slices.Compare(a.name, b.name) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		count := 1
		if r.URL.Path == "/bulk" {
			count, _ = strconv.Atoi(r.URL.Query().Get("rows"))
		}
		answer := Answer{Rows: []Row{}}
		for _, name := range r.URL.Query()["oid"] {
			at, found := slices.BinarySearchFunc(all, parts(name), compare)
			if r.URL.Path == "/get" {
				if found {
					answer.Rows = append(answer.Rows, all[at].row)
				} else {
					answer.Rows = append(answer.Rows, Row{OID: name, Type: "nothing"})
				}
				continue
			}
			if found {
				at++
			}
			for i := at; i < at+count; i++ {
				if i >= len(all) {
					answer.Rows = append(answer.Rows, Row{OID: name, Type: "end"})
					break
				}
				answer.Rows = append(answer.Rows, all[i].row)
				name = all[i].row.OID.(string)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	})
}
