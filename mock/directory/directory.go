// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package directory simulates an Active Directory domain of a made-up company. It answers real
// LDAP requests (see Serve) and records them.
package directory

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

const (
	Base = "DC=birkholm,DC=example"
	User = "besfort@birkholm.example"
	// valueRange is how many values of one attribute the directory sends at once.
	valueRange = 1500
)

// Entry is one object. Attributes hold a list of texts; objectSid is base64.
type Entry struct {
	DN         any            `json:"dn"`
	Attributes map[string]any `json:"attributes"`
}

// Answer is what the directory sends for one search.
type Answer struct {
	Entries []Entry `json:"entries"`
	Cookie  any     `json:"cookie"`
}

type object struct {
	dn         string
	attributes map[string][]string // by their name in small letters
}

// Server is the simulated directory. It is a handler for Serve.
type Server struct {
	password string
	now      time.Time
	objects  []*object
	byDN     map[string]*object

	mu       sync.Mutex
	requests []string
}

// New makes a domain with this many people. They all sign in with password.
func New(password string, now time.Time, people int) *Server {
	s := &Server{password: password, now: now, byDN: map[string]*object{}}
	s.fill(people)
	return s
}

// Requests are all requests so far: the operation and, for a search, what it asked for.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

// Set changes one attribute of an object, or adds the object. The memberOf of members that come or
// go changes with it, as in the real directory.
func (s *Server) Set(dn, attribute string, values ...string) {
	o := s.byDN[strings.ToLower(dn)]
	if o == nil {
		o = &object{dn, map[string][]string{"distinguishedname": {dn}}}
		s.objects = append(s.objects, o)
		s.byDN[strings.ToLower(dn)] = o
	}
	name := strings.ToLower(attribute)
	if name == "member" {
		for _, m := range o.attributes[name] {
			if member := s.byDN[strings.ToLower(m)]; member != nil && !slices.Contains(values, m) {
				member.attributes["memberof"] = slices.DeleteFunc(member.attributes["memberof"], func(group string) bool { return strings.EqualFold(group, dn) })
			}
		}
		for _, m := range values {
			if member := s.byDN[strings.ToLower(m)]; member != nil && !slices.Contains(o.attributes[name], m) {
				member.attributes["memberof"] = append(member.attributes["memberof"], dn)
			}
		}
	}
	o.attributes[name] = values
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	line := strings.TrimPrefix(r.URL.Path, "/")
	if query, err := url.QueryUnescape(r.URL.RawQuery); err == nil && query != "" {
		line += " " + query
	}
	s.requests = append(s.requests, line)
	s.mu.Unlock()
	user, password, _ := r.BasicAuth()
	switch {
	case r.Method != http.MethodGet:
		w.WriteHeader(http.StatusMethodNotAllowed)
	case user != User || password != s.password:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/search":
		s.search(w, r.URL.Query())
	default:
		_, _ = w.Write([]byte("{}"))
	}
}

func (s *Server) search(w http.ResponseWriter, q url.Values) {
	filter, err := ldap.CompileFilter(q.Get("filter"))
	from, wrong := strconv.Atoi("0" + q.Get("cookie"))
	base := strings.ToLower(q.Get("base"))
	if err != nil || wrong != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if s.byDN[base] == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	size, _ := strconv.Atoi(q.Get("size"))
	a := Answer{Entries: []Entry{}, Cookie: ""}
	found := 0
	for _, o := range s.objects {
		dn := strings.ToLower(o.dn)
		if dn != base && (q.Get("scope") == "0" || dn == "" || !strings.HasSuffix(dn, ","+base)) || !matches(filter, o) {
			continue
		}
		found++
		if found <= from {
			continue
		}
		if len(a.Entries) == 1000 || size > 0 && len(a.Entries) == size {
			if size == 0 {
				w.WriteHeader(http.StatusBadGateway) // too many for one answer
				return
			}
			a.Cookie = strconv.Itoa(found - 1)
			break
		}
		a.Entries = append(a.Entries, Entry{o.dn, o.show(q["attribute"])})
	}
	_ = json.NewEncoder(w).Encode(a)
}

func (o *object) show(names []string) map[string]any {
	out := map[string]any{}
	for _, asked := range names {
		name, from, ranged := strings.Cut(asked, ";range=")
		values := o.attributes[strings.ToLower(name)]
		first, _ := strconv.Atoi(strings.TrimSuffix(from, "-*"))
		if len(values) <= first {
			continue
		}
		if rest := values[first:]; ranged || len(rest) > valueRange {
			end := "*"
			if len(rest) > valueRange {
				rest, end = rest[:valueRange], strconv.Itoa(first+valueRange-1)
				if !ranged {
					out[name] = []string{} // the real directory sends the plain name without values, too
				}
			}
			out[fmt.Sprintf("%s;range=%d-%s", name, first, end)] = rest
			continue
		}
		out[name] = values
	}
	return out
}

// matches evaluates a compiled LDAP filter.
func matches(f *ber.Packet, o *object) bool {
	is := func(p *ber.Packet) bool { return matches(p, o) }
	part := func(i int) string { return strings.ToLower(f.Children[i].Data.String()) }
	switch f.Tag {
	case ldap.FilterAnd:
		return !slices.ContainsFunc(f.Children, func(p *ber.Packet) bool { return !is(p) })
	case ldap.FilterOr:
		return slices.ContainsFunc(f.Children, is)
	case ldap.FilterNot:
		return !is(f.Children[0])
	case ldap.FilterPresent:
		return len(o.attributes[strings.ToLower(f.Data.String())]) > 0
	case ldap.FilterEqualityMatch:
		want := part(1)
		if part(0) == "objectsid" {
			want = strings.ToLower(base64.StdEncoding.EncodeToString(f.Children[1].Data.Bytes()))
		}
		return slices.ContainsFunc(o.attributes[part(0)], func(v string) bool { return strings.ToLower(v) == want })
	case ldap.FilterSubstrings:
		return slices.ContainsFunc(o.attributes[part(0)], func(v string) bool {
			v = strings.ToLower(v)
			for _, p := range f.Children[1].Children {
				i := strings.Index(v, strings.ToLower(p.Data.String()))
				if i < 0 || p.Tag == ldap.FilterSubstringsInitial && i > 0 {
					return false
				}
				v = v[i+p.Data.Len():]
			}
			return true
		})
	}
	return false
}

// SID returns the identifier of an account of this domain, or of a built-in group below 1000.
func SID(rid uint32) string {
	b := []byte{1, 2, 0, 0, 0, 0, 0, 5}
	parts := []uint32{32, rid}
	if rid == 0 || rid >= 1000 || rid >= 500 && rid < 540 {
		b[1], parts = 5, []uint32{21, 1111, 2222, 3333, rid}
		if rid == 0 {
			b[1], parts = 4, parts[:4]
		}
	}
	for _, p := range parts {
		b = binary.LittleEndian.AppendUint32(b, p)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// FileTime writes a time as the directory does: in steps of 100 nanoseconds since 1601.
func FileTime(t time.Time) string {
	return strconv.FormatInt((t.Unix()+11644473600)*10_000_000, 10)
}
