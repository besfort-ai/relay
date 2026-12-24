// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/relay/internal/devicetls"
)

type quotingError struct{ timeout bool }

func (quotingError) Error() string   { return `malformed answer "hunter2"` }
func (e quotingError) Timeout() bool { return e.timeout }
func (quotingError) Temporary() bool { return false }

// Only errors that can't hold text from the device are passed on.
func TestConnectionError(t *testing.T) {
	for _, c := range []struct {
		err     error
		want    string
		timeout bool
	}{
		{quotingError{timeout: true}, "the device did not answer in time; try again, and check the device if it happens again", true},
		{quotingError{}, "the device did not send a valid answer; check that the address and the port are right", false},
		{errors.New("hunter2"), "the device did not send a valid answer; check that the address and the port are right", false},
		{&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, "the connection to the device broke off (connection reset); try again, and check the device if it happens again", false},
		{&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Name: "fw.example.lan", IsNotFound: true}}, "the name fw.example.lan is not known in the relay's network; check the address, or use the IP address", false},
		{&net.DNSError{Name: "fw.example.lan", IsTimeout: true}, "the name server of the relay's computer could not say where fw.example.lan is; check that name server, or use the IP address", true},
	} {
		for _, err := range []error{c.err, &url.Error{Op: "Get", URL: "https://hunter2", Err: fmt.Errorf("hunter2: %w", c.err)}} {
			got := devicetls.Error(err)
			var network net.Error
			if got.Error() != c.want || (errors.As(got, &network) && network.Timeout()) != c.timeout {
				t.Errorf("devicetls.Error(%v) = %v, want %q, timeout %v", err, got, c.want, c.timeout)
			}
		}
	}
}

// Many questions wait for the second try of a refused key. Only one of them makes it.
func TestOneQuestionTriesTheKeyAgain(t *testing.T) {
	now := time.Now()
	c := &Client{now: func() time.Time { return now }}
	_ = c.failed(&try{}, &APIError{Status: http.StatusUnauthorized})
	now = now.Add(secondTry)
	_, first := c.holdBack()
	if _, second := c.holdBack(); first != nil || second == nil {
		t.Errorf("the first question: %v, the second: %v", first, second)
	}
}

// quietFortiGate gives one answer after the other: a status, or one of these.
type quietFortiGate struct {
	t       *testing.T
	answers []int
	asked   int
}

const (
	never  = -iota - 1 // no answer
	away               // it can't be reached, so it doesn't get the key
	cut                // the answer stops after its first line
	cut401             // the same, and the first line says 401
	html               // a page that isn't JSON
)

type endless struct{ ctx context.Context }

func (e endless) Read([]byte) (int, error) { <-e.ctx.Done(); return 0, e.ctx.Err() }
func (endless) Close() error               { return nil }

func (f *quietFortiGate) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked++
	if f.asked > len(f.answers) {
		f.t.Error("one question too many reached the FortiGate")
		return nil, errors.New("too many")
	}
	a := f.answers[f.asked-1]
	if a == away {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	switch a {
	case never:
		<-r.Context().Done()
		return nil, r.Context().Err()
	case cut:
		return &http.Response{StatusCode: http.StatusOK, Body: endless{r.Context()}}, nil
	case cut401:
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: endless{r.Context()}}, nil
	}
	if a == html {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("<html>"))}, nil
	}
	return &http.Response{StatusCode: a, Body: io.NopCloser(strings.NewReader(`{"status":"success","results":{}}`))}, nil
}

// A question without an answer can have been a try with a wrong key, also when somebody stopped it.
// So it counts as one. A key that worked before gets more patience.
func TestUnansweredQuestionsCount(t *testing.T) {
	const second, minute, day = time.Second, time.Minute, 24 * time.Hour
	const slow, refused, held, long, fine, off = "GET /api/v2/monitor/system/status: the device did not answer in time", "HTTP 401", "waits a minute", "waits 5 minutes", "", "GET /api/v2/monitor/system/status: the address in the settings can't be used"
	type question struct {
		after time.Duration // since the start
		stop  time.Duration // when somebody stops it, 0 for never, -1 for before
		want  string
	}
	for name, x := range map[string]struct {
		answers   []int
		questions []question
	}{
		"too late, then refused": {[]int{never, 401}, []question{
			{0, 0, slow}, {21 * second, 0, held}, {80*second - 1, 0, held}, {80 * second, 0, refused}, {day, 0, refused}}},
		"stopped, then refused": {[]int{never, 401}, []question{
			{0, second, "canceled"}, {2 * second, 0, "What happened last: somebody stopped"}, {61 * second, 0, refused}, {day, 0, refused}}},
		"cut, then refused": {[]int{cut, 401}, []question{
			{0, 0, "the answer is not complete"}, {21 * second, 0, held}, {2 * minute, 0, refused}, {day, 0, refused}}},
		"refused, and the rest never comes": {[]int{cut401, 401}, []question{
			{0, 0, refused}, {second, 0, refused}, {5 * minute, 0, refused}, {day, 0, refused}}},
		"never an answer": {[]int{never, never, never}, []question{
			{0, 0, slow}, {minute, 0, held}, {2 * minute, 0, slow}, {7 * minute, 0, long}, {8 * minute, 0, slow}}},
		"too late, then taken": {[]int{never, 200, never, 200}, []question{
			{0, 0, slow}, {6 * minute, 0, fine}, {7 * minute, 0, slow}, {8 * minute, 0, fine}}},
		"slow with a good key": {[]int{200, never, never, never, 200, never, 200}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, slow}, {2*minute + 21*second, 0, held}, {4 * minute, 0, slow},
			{9 * minute, 0, long}, {10 * minute, 0, fine}, {11 * minute, 0, slow}, {12 * minute, 0, fine}}},
		"the key was changed": {[]int{200, never, 401, 401}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, refused}, {3 * minute, 0, refused}, {7 * minute, 0, refused}, {day, 0, refused}}},
		"no answer twice, then refused": {[]int{200, never, never, 401}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, slow}, {4 * minute, 0, refused}, {10 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then stopped": {[]int{401, never}, []question{
			{0, 0, refused}, {5 * minute, second, "canceled"}, {6 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then not reached": {[]int{401, away, 401}, []question{
			{0, 0, refused}, {5 * minute, 0, off}, {6 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then a problem": {[]int{401, 500, 401}, []question{
			{0, 0, refused}, {5 * minute, 0, "HTTP 500"}, {5*minute + 1, 0, refused}, {10*minute - 1, 0, refused}, {10 * minute, 0, refused}, {day, 0, refused}}},
		"blocked, then no answer": {[]int{429, never, never, 200}, []question{
			{0, 0, "HTTP 429"}, {minute, 0, slow}, {6 * minute, 0, long}, {7 * minute, 0, slow}, {13 * minute, 0, fine}}},
		"an answer that says nothing about the key": {[]int{never, 500, 302, html, 200}, []question{
			{0, 0, slow}, {21 * second, 0, "What happened last: GET /api/v2/monitor/system/status: the device did not answer in time"},
			{2 * minute, 0, "HTTP 500"}, {3*minute - 1, 0, "What happened last: GET /api/v2/monitor/system/status returned HTTP 500"},
			{3 * minute, 0, "HTTP 302"}, {4*minute - 1, 0, "returned HTTP 302"},
			{4 * minute, 0, "not FortiOS JSON"}, {5*minute - 1, 0, "not FortiOS JSON"}, {5 * minute, 0, fine}}},
		"a problem, without a doubt about the key": {[]int{500, 500, html, 200}, []question{
			{0, 0, "HTTP 500"}, {1, 0, "HTTP 500"}, {2, 0, "not FortiOS JSON"}, {3, 0, fine}}},
		"no answer, then not reached": {[]int{never, away, away, 200}, []question{
			{0, 0, slow}, {2 * minute, 0, off}, {2*minute + second, 0, off}, {2*minute + 2*second, 0, fine}}},
		"stopped before it began": {[]int{200}, []question{
			{0, -1, "canceled"}, {1, 0, fine}}},
		"a missing right": {[]int{403, never, 200}, []question{
			{0, 0, "HTTP 403"}, {minute, 0, slow}, {2 * minute, 0, fine}}},
		"not reached": {[]int{away, away, 200}, []question{
			{0, 0, off}, {second, 0, off}, {2 * second, 0, fine}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &quietFortiGate{t: t, answers: x.answers}
				c := &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: time.Now, http: &http.Client{Transport: f, Timeout: 20 * second}}
				start := time.Now()
				for _, q := range x.questions {
					time.Sleep(q.after - time.Since(start))
					ctx, cancel := context.WithCancel(t.Context())
					if q.stop > 0 {
						time.AfterFunc(q.stop, cancel)
					} else if q.stop < 0 {
						cancel()
					}
					_, err := c.get(ctx, PathSystemStatus, nil)
					cancel()
					if q.want == "" && err != nil || q.want != "" && !strings.Contains(fmt.Sprint(err), q.want) {
						t.Errorf("after %s: %v, want %q", q.after, err, q.want)
					}
					var slow net.Error
					if err != nil && strings.Contains(err.Error(), "What happened last") && (errors.Is(err, context.Canceled) || errors.As(err, &slow)) {
						t.Errorf("after %s: this question has the end of another one", q.after)
					}
				}
				if f.asked != len(f.answers) {
					t.Errorf("%d questions reached the FortiGate, want %d", f.asked, len(f.answers))
				}
			})
		})
	}
}

// Questions at the same time are one try. One that was stopped before it began is none.

// slowFortiGate gives the same answer each time, after a while.
type slowFortiGate struct {
	after time.Duration
	right func() bool // whether the key is right
	asked atomic.Int32
}

func (f *slowFortiGate) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked.Add(1)
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(f.after):
	}
	status := http.StatusOK
	if !f.right() {
		status = http.StatusUnauthorized
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"status":"success","version":"v7.4.9","results":{}}`))}, nil
}

func (f *slowFortiGate) client() *Client {
	return &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: time.Now, http: &http.Client{Transport: f, Timeout: 20 * time.Second}}
}

// Questions that overlap all the time count too: a key that was changed is not sent without end.
func TestUnansweredQuestionsOverlap(t *testing.T) {
	for askers := 1; askers <= 3; askers++ {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			f := &slowFortiGate{after: 25 * time.Second, right: func() bool { return false }}
			c := f.client()
			c.key.accepted()
			var all sync.WaitGroup
			for i := range askers {
				all.Go(func() {
					time.Sleep(time.Duration(i) * 7 * time.Second)
					for time.Since(start) < time.Hour {
						_, _ = c.get(t.Context(), PathSystemStatus, nil)
						time.Sleep(time.Second)
					}
				})
			}
			all.Wait()
			// Two tries at once, one after a minute, then one every 5 minutes and its 20 seconds.
			if n := int(f.asked.Load()); n < 10 || n > 12+3*askers {
				t.Errorf("%d askers: the key was sent %d times in an hour", askers, n)
			}
		})
	}
}

// Two questions at the same time are one try, whatever their ends are.
func TestTwoQuestionsAtTheSameTime(t *testing.T) {
	for name, x := range map[string]struct {
		taken   bool
		second  int // the answer to the second question
		third   string
		reached int
	}{
		"both without an answer, with a key that worked": {true, never, "", 3},
		"no answer and refused":                          {false, 401, "HTTP 401", 2},
	} {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			f := &quietFortiGate{t: t, answers: []int{never, x.second, 200, 200}}
			c := &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: func() time.Time { return now }, http: &http.Client{Transport: f}}
			c.key.taken = x.taken
			first, err := c.holdBack()
			if err != nil {
				t.Fatal(err)
			}
			second, err := c.holdBack()
			if err != nil {
				t.Fatal(err)
			}
			first.sent.Store(true)
			second.sent.Store(true)
			now = now.Add(time.Second)
			c.ended(first, context.Canceled, false)
			now = now.Add(time.Second)
			if x.second == never {
				c.ended(second, context.Canceled, false)
			} else {
				_ = c.failed(second, &APIError{Status: x.second})
				c.ended(second, errors.New("refused"), true)
			}
			f.asked = 2
			if _, err := c.get(t.Context(), PathSystemStatus, nil); x.third == "" && err != nil || x.third != "" && !strings.Contains(fmt.Sprint(err), x.third) {
				t.Errorf("%s: %v, want %q", name, err, x.third)
			}
			if f.asked != x.reached {
				t.Errorf("%s: %d questions reached the FortiGate, want %d", name, f.asked, x.reached)
			}
			now = now.Add(secondTry)
			if _, err := c.get(t.Context(), PathSystemStatus, nil); err != nil { // the second try is still there
				t.Errorf("%s: 5 minutes later: %v", name, err)
			}
		})
	}
}

// The relay's own check waits for 10 seconds. A FortiGate that needs longer stays usable all the same,
// and gets one question of the check at a time.
func TestCheckOfASlowFortiGate(t *testing.T) {
	for _, after := range []time.Duration{9 * time.Second, 11 * time.Second, 19 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			f := &slowFortiGate{after: after, right: func() bool { return true }}
			c := f.client()
			start, over := time.Now(), make(chan struct{})
			go func() {
				defer close(over)
				for time.Since(start) < 6*time.Hour {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					version, err := c.check(ctx)
					var slow net.Error
					late := errors.As(err, &slow) && slow.Timeout()
					if late != (after > 10*time.Second) || !late && (err != nil || version != "v7.4.9") {
						t.Errorf("%s: the check got %q, %v", after, version, err)
					}
					cancel()
					time.Sleep(time.Minute)
				}
			}()
			for time.Since(start) < 6*time.Hour {
				if _, err := c.get(t.Context(), PathSystemStatus, nil); err != nil {
					t.Fatalf("%s: a question after %s: %v", after, time.Since(start), err)
				}
				time.Sleep(97 * time.Second)
			}
			<-over
			time.Sleep(time.Minute)
			f.asked.Store(0)
			ended, cancel := context.WithCancel(t.Context())
			cancel()
			_, err := c.check(ended)
			if synctest.Wait(); !errors.Is(err, context.Canceled) || f.asked.Load() != 0 {
				t.Errorf("%s: a check that ended before it began: %v, asked %d times", after, err, f.asked.Load())
			}
			for range 3 {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				_, _ = c.check(ctx)
				cancel()
			}
			if n := f.asked.Load(); n != 1 {
				t.Errorf("%s: three checks within 3 seconds asked %d times, want 1", after, n)
			}
			time.Sleep(time.Minute)
			if _, _ = c.check(t.Context()); f.asked.Load() != 2 {
				t.Errorf("%s: the next check did not ask", after)
			}
		})
	}
}

// The check asks beside the caller, who can't catch a crash there.
func TestCrashInTheCheck(t *testing.T) {
	c := (&slowFortiGate{right: func() bool { panic("hunter2") }}).client()
	for range 2 {
		if _, err := c.check(t.Context()); err == nil || !strings.Contains(err.Error(), "crashed: string at fortigate/client_internal_test.go") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%v", err)
		}
	}
}
