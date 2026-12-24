// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package keyserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// half is a server that notices that nobody waits any more, and then closes its half answer properly.
type half struct {
	status int
	begun  string
}

func (h half) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: h.status, Request: r, Body: io.NopCloser(io.MultiReader(strings.NewReader(h.begun), untilNobodyWaits{r.Context()}))}, nil
}

type untilNobodyWaits struct{ context.Context }

func (u untilNobodyWaits) Read([]byte) (int, error) {
	<-u.Done()
	return 0, io.EOF
}

// A half answer never counts, whether it looks whole or not.
func TestHalfAnswer(t *testing.T) {
	for name, h := range map[string]half{
		"a secret": {200, `{"key":"half"}`},
		"nothing":  {200, " "},
		"a no":     {404, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s, err := New("OpenBao", "openbao", "https://bao.example.com", "", "", 30*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			s.http.Transport = h
			var got struct{ Key string }
			status, err := s.Ask(t.Context(), http.MethodGet, "/", nil, nil, nil, &got)
			if status != 0 || got.Key != "" || err == nil || !strings.Contains(err.Error(), "OpenBao did not answer in time") {
				t.Errorf("after the time limit: %d, %q, %v", status, got.Key, err)
			}
			s.timeout = time.Minute
			ctx, stop := context.WithCancel(t.Context())
			time.AfterFunc(30*time.Millisecond, stop)
			if status, err = s.Ask(ctx, http.MethodGet, "/", nil, nil, nil, &got); status != 0 || got.Key != "" || !errors.Is(err, context.Canceled) {
				t.Errorf("after a stop: %d, %q, %v", status, got.Key, err)
			}
		})
	}
}

// Only a server that is away counts for the keys after this one.
func TestStart(t *testing.T) {
	var s Start
	signIns := 0
	signIn := func() (string, error) { signIns++; return "token", nil }
	for _, err := range []error{nil, ErrBusy, errTooLarge} {
		if got := s.Failed(err); !errors.Is(got, err) {
			t.Errorf("%v became %v", err, got)
		}
		if token, err := s.Token(signIn); token != "token" || err != nil || signIns != 1 {
			t.Errorf("after %v: %q, %v, %d sign-ins", err, token, err, signIns)
		}
	}
	gone := (&Server{Name: "OpenBao"}).named(io.ErrUnexpectedEOF)
	if got := s.Failed(gone); !errors.Is(got, gone) {
		t.Errorf("%v became %v", gone, got)
	}
	if token, err := s.Token(signIn); token != "" || !errors.Is(err, gone) || signIns != 1 {
		t.Errorf("after the server went away: %q, %v, %d sign-ins", token, err, signIns)
	}
}
