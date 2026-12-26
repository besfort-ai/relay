// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package unifi is a small simulation of the API of a UniFi console for tests. It follows Ubiquiti's public
// description of version 10.1.84; all data is made up. A request that would change something is only counted.
package unifi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

type (
	object = map[string]any
	list   = []any
)

// The two sites of the simulated console.
var Office, Shop = ID(1), ID(2)

// ID makes the id of a thing from a number.
func ID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// Server answers like one console.
type Server struct {
	key     string
	Answers map[string]any // by address below /v1/. A test may change them.
	Refused map[string]int // status instead of an answer
	Changes atomic.Int64   // requests that would have changed something
	Most    int            // entries in one page
}

// New makes a console that knows this key.
func New(key string) *Server {
	return &Server{key: key, Answers: answers(), Refused: map[string]int{}, Most: 200}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	say := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(object{"statusCode": status, "statusName": code, "message": code})
	}
	if r.Header.Get("X-API-KEY") != s.key {
		say(http.StatusUnauthorized, "UNAUTHORIZED")
		return
	}
	if r.Method != http.MethodGet {
		s.Changes.Add(1)
		say(http.StatusForbidden, "FORBIDDEN")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/proxy/network/integration/v1/")
	answer, found := s.Answers[path]
	switch {
	case s.Refused[path] != 0:
		say(s.Refused[path], "REFUSED")
	case !found:
		say(http.StatusNotFound, "NOT_FOUND")
	default:
		if rows, ok := answer.(list); ok {
			answer = s.page(rows, r)
		}
		_ = json.NewEncoder(w).Encode(answer)
	}
}

// page is a part of a list, the way the console sends one.
func (s *Server) page(rows list, r *http.Request) object {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = 25
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	from := min(max(offset, 0), len(rows))
	part := rows[from:min(from+min(limit, s.Most), len(rows))]
	return object{"offset": offset, "limit": limit, "count": len(part), "totalCount": len(rows), "data": part}
}

func answers() map[string]any {
	device := func(n int, name, model, state, firmware string, newer bool, features ...any) object {
		return object{"id": ID(n), "name": name, "model": model, "state": state, "ipAddress": fmt.Sprintf("192.0.2.%d", n), "macAddress": fmt.Sprintf("00:53:00:00:00:%02x", n), "firmwareVersion": firmware,
			"firmwareUpdatable": newer, "supported": true, "features": features, "interfaces": list{"ports"}}
	}
	network := func(n int, name string, vlan int, by string) object {
		return object{"id": ID(n), "name": name, "vlanId": vlan, "enabled": true, "default": vlan == 1, "management": by, "metadata": object{"origin": "USER_DEFINED"}}
	}
	office, shop := "sites/"+Office+"/", "sites/"+Shop+"/"
	return map[string]any{
		"info":  object{"applicationVersion": "10.1.84"},
		"sites": list{object{"id": Office, "internalReference": "default", "name": "Office"}, object{"id": Shop, "internalReference": "abc123", "name": "Shop"}},
		office + "devices": list{
			device(11, "Gateway", "UDM Pro", "ONLINE", "4.4.6", false, "gateway", "switching"),
			device(12, "Switch cellar", "USW Pro 24", "ONLINE", "7.2.120", true, "switching"),
			device(13, "AP meeting room", "U6 Pro", "CONNECTION_INTERRUPTED", "6.7.17", false, "accessPoint"),
		},
		shop + "devices":    list{device(14, "AP shop", "U7 Pro", "ONLINE", "8.0.26", false, "accessPoint")},
		office + "networks": list{network(31, "Default", 1, "GATEWAY"), network(32, "Guests", 20, "GATEWAY"), network(33, "Cameras", 30, "UNMANAGED")},
		shop + "networks":   list{network(34, "Default", 1, "SWITCH")},
		// The console would send this too, with the password. Nobody may ask for it.
		office + "wifi/broadcasts/" + ID(41): object{"id": ID(41), "name": "Office", "securityConfiguration": object{"type": "WPA2_WPA3_PERSONAL", "passphrase": "not-asked-for-1"}},
	}
}
