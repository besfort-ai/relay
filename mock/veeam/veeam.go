// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package veeam is a small simulation of the REST API of Veeam Backup & Replication for tests. It follows Veeam's
// public guide of the API. All answers are made up, and nobody has compared them with a real server.
package veeam

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
)

// ID is the application of the relay.
const ID = "urn:veeam:oauth:client:app-00000000made0up000000000000abcde"

// Object is an answer.
type Object = map[string]any

// Server answers like one backup server.
type Server struct {
	mu      sync.Mutex
	secret  string
	token   string
	tokens  []string
	signIns int
	others  []string

	// Time is the answer to the question for the clock.
	Time Object
	// Lasts is how many seconds a token is good for.
	Lasts int
}

// New builds a server that lets in the application with this secret.
func New(secret string) *Server {
	return &Server{
		secret: secret, Lasts: 900,
		Time: Object{"serverTime": "2026-12-25T08:30:15.1234567+01:00", "timeZone": "(UTC+01:00) Made-up time zone", "ianaTimeZoneId": "Etc/GMT-1"},
	}
}

// SignIns is how often somebody got a token.
func (s *Server) SignIns() int { s.mu.Lock(); defer s.mu.Unlock(); return s.signIns }

// Others are the requests that were neither the sign-in nor a GET without a body.
func (s *Server) Others() []string { s.mu.Lock(); defer s.mu.Unlock(); return s.others }

// Tokens are all that it has given out.
func (s *Server) Tokens() []string { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.tokens) }

// Token is the one that is good now.
func (s *Server) Token() string { s.mu.Lock(); defer s.mu.Unlock(); return s.token }

// Restart ends all tokens.
func (s *Server) Restart() { s.mu.Lock(); defer s.mu.Unlock(); s.token = "" }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	say := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(code int, kind string) {
		say(code, Object{"errorCode": kind, "message": "made up: " + kind, "resourceId": nil})
	}
	if r.Header.Get("x-api-version") != "1.3-rev3" {
		refuse(http.StatusBadRequest, "UnexpectedContent")
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/api/oauth2/token" {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		if string(body) != "grant_type=client_credentials" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			refuse(http.StatusBadRequest, "UnexpectedContent")
			return
		}
		if want := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(ID)+":"+url.QueryEscape(s.secret))); r.Header.Get("Authorization") != want {
			refuse(http.StatusUnauthorized, "AccessDenied")
			return
		}
		s.signIns++
		s.token = rand.Text() + "." + rand.Text()
		s.tokens = append(s.tokens, s.token)
		say(http.StatusOK, Object{"access_token": s.token, "token_type": "bearer", "expires_in": s.Lasts})
		return
	}
	if body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10)); r.Method != http.MethodGet || len(body) > 0 {
		s.others = append(s.others, r.Method+" "+r.URL.Path)
		refuse(http.StatusForbidden, "AccessDenied")
		return
	}
	if s.token == "" || r.Header.Get("Authorization") != "Bearer "+s.token {
		refuse(http.StatusUnauthorized, "AccessDenied")
		return
	}
	if r.URL.Path != "/api/v1/serverTime" {
		refuse(http.StatusNotFound, "NotFound")
		return
	}
	say(http.StatusOK, s.Time)
}
