// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

var alice, claude = Party{"p1", "Alice"}, Party{"c1", "Claude"}

// tools echoes its arguments, or waits until somebody ends the call and says why it ended.
type tools struct {
	runs, now, most atomic.Int64 // all calls, those that run, and the most that ran together
	ended           chan error
	stopping        time.Duration // how long a call takes to stop
}

func (x *tools) run(ctx context.Context, c Call) Result {
	x.runs.Add(1)
	for n, most := x.now.Add(1), x.most.Load(); n > most && !x.most.CompareAndSwap(most, n); most = x.most.Load() {
	}
	defer x.now.Add(-1)
	if c.Tool == "slow" {
		<-ctx.Done()
		time.Sleep(x.stopping)
		x.ended <- context.Cause(ctx)
		return Result{Texts: []string{"too late"}}
	}
	return Result{Texts: []string{string(c.Args), c.Person.Name, c.Connection.Name}}
}

// calls connects a relay that runs the tools above.
func (s *site) calls(t *testing.T, change ...func(*Relay)) (*tools, *Conn) {
	t.Helper()
	x := &tools{ended: make(chan error, 100)}
	s.relay(t, append([]func(*Relay){func(r *Relay) { r.Run = x.run }}, change...)...)
	return x, s.next(t)
}

func call(c *Conn, ctx context.Context, tool, args string) (Result, error) {
	return c.Call(ctx, Call{Tool: tool, Args: json.RawMessage(args), Person: alice, Connection: claude})
}

func TestCallsAtTheSameTime(t *testing.T) {
	_, c := newSite(t).calls(t)
	var wg sync.WaitGroup
	for n := range MaxCalls {
		wg.Go(func() {
			for i := range 20 { // the next one right after a result finds a place
				args := fmt.Sprintf(`{"n":%d}`, 100*n+i)
				res, err := call(c, t.Context(), "echo", args)
				if err != nil || strings.Join(res.Texts, " ") != args+" Alice Claude" {
					t.Errorf("%s: %v, %v", args, res, err)
				}
			}
		})
	}
	wg.Wait()
	if _, err := call(c, t.Context(), "echo", ""); err != nil {
		t.Errorf("without arguments: %v", err)
	}
}

func TestALostConnectionEndsTheCalls(t *testing.T) {
	s := newSite(t)
	x, c := s.calls(t)
	x.stopping = 10 * fast.pause
	failed := make(chan error, 1)
	go func() { _, err := call(c, t.Context(), "slow", ""); failed <- err }()
	for x.runs.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	c.Close()
	wantErr(t, soon(t, failed), ErrDisconnected)
	select {
	case err := <-x.ended:
		wantErr(t, err, ErrDisconnected)
	case <-s.conns:
		t.Fatal("the relay is back while the old call still runs")
	}
	_, err := call(c, t.Context(), "echo", "")
	wantErr(t, err, ErrDisconnected)

	// The relay comes back by itself. Its first call has the number of the old one, and gets its
	// own result.
	again := s.next(t)
	if res, err := call(again, t.Context(), "echo", `{"new":1}`); err != nil || res.Texts[0] != `{"new":1}` {
		t.Errorf("after the return: %v, %v", res, err)
	}
	if n := x.runs.Load(); n != 2 {
		t.Errorf("%d calls ran, want the old one and the new one", n)
	}
}

func TestCancel(t *testing.T) {
	s := newSite(t)
	x, c := s.calls(t)
	ctx, cancel := context.WithCancel(t.Context())
	failed := make(chan error, 1)
	go func() { _, err := call(c, ctx, "slow", ""); failed <- err }()
	for x.runs.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	wantErr(t, soon(t, failed), ErrCanceled)
	wantErr(t, soon(t, x.ended), ErrCanceled)

	// A caller who is gone already starts nothing, and a cancel for a finished or unknown call
	// does no harm.
	runs := x.runs.Load()
	gone, now := context.WithCancel(t.Context())
	now()
	_, err := call(c, gone, "slow", "")
	wantErr(t, err, ErrCanceled)
	past, end := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer end()
	_, err = call(c, past, "slow", "")
	wantErr(t, err, ErrTimeLimit)
	almost, end := context.WithTimeout(t.Context(), 900*time.Microsecond)
	defer end()
	_, err = call(c, almost, "slow", "")
	wantErr(t, err, ErrTimeLimit)
	for _, id := range []uint64{1, 2, 99} {
		if err := c.wire.send(t.Context(), message{Kind: kindCancel, ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := call(c, t.Context(), "echo", ""); err != nil {
		t.Errorf("after the cancels: %v", err)
	}
	if n := x.runs.Load(); n != runs+1 {
		t.Errorf("%d calls ran for callers who were gone", n-runs-1)
	}
	// Canceled calls make room for others.
	for range 2 * MaxCalls {
		short, end := context.WithTimeout(t.Context(), 5*time.Millisecond)
		_, err := call(c, short, "slow", "")
		end()
		wantErr(t, err, ErrTimeLimit)
	}
	if _, err := call(c, t.Context(), "echo", ""); err != nil {
		t.Errorf("after many canceled calls: %v", err)
	}
}

func TestLimitsOfACall(t *testing.T) {
	slow := fast // the longest messages take a slow computer a while
	slow.write, slow.silence = 20*time.Second, time.Minute
	s := newSite(t, func(s *Server) { s.times = slow })
	logs := make(chan string, 100)
	x, c := s.calls(t, func(r *Relay) {
		r.times, r.Log = slow, slog.New(slog.NewTextHandler(lines(logs), nil))
		echo := r.Run
		r.Run = func(ctx context.Context, c Call) Result {
			switch string(c.Args) {
			case `"crash"`:
				panic("hunter2")
			case `"large"`:
				return Result{Texts: []string{strings.Repeat("x", MaxResult)}}
			case `"too large"`:
				return Result{Texts: []string{strings.Repeat("x", MaxResult), "x"}}
			case `"nothing"`:
				return Result{}
			case `"many"`:
				return Result{Texts: make([]string, MaxTexts+1)}
			case `"not UTF-8"`: // each \xff arrives as three bytes
				return Result{Texts: []string{strings.Repeat("x\xff", MaxResult/2)}}
			case `"marks"`:
				return Result{Texts: []string{strings.Repeat("<", MaxResult)}}
			case `"lines"`: // the longest message within the limits
				texts := make([]string, MaxTexts)
				texts[0] = strings.Repeat("\n", MaxResult)
				return Result{Texts: texts}
			case `"longer as JSON"`:
				return Result{Texts: []string{strings.Repeat("\x01", MaxResult)}}
			}
			return echo(ctx, c)
		}
	})
	for args, want := range map[string]error{
		`"large"`: nil, `"nothing"`: nil, `"too large"`: ErrTooLarge, `"many"`: ErrTooLarge, `"longer as JSON"`: ErrTooLarge, `"crash"`: ErrCallFailed,
		`"not UTF-8"`: ErrTooLarge, `"marks"`: nil, `"` + strings.Repeat("<", MaxArgs-2) + `"`: nil,
		`"` + strings.Repeat("x", MaxArgs-2) + `"`: nil, `"` + strings.Repeat("x", MaxArgs-1) + `"`: ErrTooLarge, `{`: ErrMessage,
		strings.Repeat("[", 10_000) + strings.Repeat("]", 10_000): ErrMessage, // valid, but not inside a message
		`"lines"`: nil,
	} {
		if _, err := call(c, t.Context(), "echo", args); !errors.Is(err, want) || (err == nil) != (want == nil) {
			t.Errorf("%.20s: %v, want %v", args, err, want)
		}
	}
	for crashed := false; !crashed; { // the log says what kind of crash and where, never its text
		line := soon(t, logs)
		crashed = strings.Contains(line, "a call crashed")
		if strings.Contains(line, "hunter2") || crashed && !strings.Contains(line, "string at link/calls_test.go:") {
			t.Errorf("log: %s", line)
		}
	}
	_, err := c.Call(t.Context(), Call{Tool: "echo", Connection: claude})
	wantErr(t, err, ErrMessage)

	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = call(c, short, "slow", "")
	wantErr(t, err, ErrTimeLimit)
	if err := soon(t, x.ended); !errors.Is(err, ErrTimeLimit) && !errors.Is(err, ErrCanceled) {
		t.Errorf("the relay ended the call with %v", err)
	}
}

// Each end keeps the limits by itself, also when the other one does not.
func TestTheServerKeepsTheLimits(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	w := s.connect(t, id, key) // a relay that never answers
	go w.keepAlive(t.Context())
	c := s.next(t)
	long, cancel := context.WithTimeout(t.Context(), time.Hour)
	defer cancel()
	for n := range MaxCalls {
		ctx, want := t.Context(), time.Minute
		if n%2 == 1 {
			ctx, want = long, MaxLimit
		}
		go func() { _, _ = call(c, ctx, "slow", "") }()
		if m := w.want(t, kindCall); m.LimitMS != want.Milliseconds() {
			t.Errorf("call %d may take %d ms, want %v", n, m.LimitMS, want)
		}
	}
	short, end := context.WithTimeout(t.Context(), time.Second)
	defer end()
	_, err := call(c, short, "echo", "")
	wantErr(t, err, ErrBusy)

	// A relay that reads nothing: callers who leave cannot pile up their messages. This server keeps the
	// full line until the last of them, also on a slow computer.
	s = newSite(t, func(s *Server) { s.times.write = time.Minute })
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	go s.connect(t, id, key).keepAlive(t.Context())
	c = s.next(t)
	go func() {
		for c.wire.sendRaw(t.Context(), make([]byte, 1<<20)) == nil { // until the line is full
		}
	}()
	time.Sleep(fast.write / 4)
	before, most := runtime.NumGoroutine(), 0
	for range 10 * MaxCalls {
		short, end := context.WithTimeout(t.Context(), 3*time.Millisecond)
		_, err := call(c, short, "echo", "")
		end()
		wantErr(t, err, ErrTimeLimit)
		most = max(most, runtime.NumGoroutine()-before)
	}
	if most > 3*MaxCalls {
		t.Errorf("the calls left %d goroutines", most)
	}
}

// A message that has its turn goes out whole, also when the caller's time is up on the way.
func TestTheTimeIsUpWhileSending(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	w := s.connect(t, id, key)
	go w.keepAlive(t.Context())
	c := s.next(t)
	const size = 32 << 20 // more than the line holds while the relay does not read
	caller, leave := context.WithCancel(t.Context())
	defer leave()
	sent := make(chan error, 1)
	out := c.wire
	out.times.write = time.Minute
	go func() { sent <- out.sendRaw(caller, make([]byte, size)) }()
	message := w.begun(t, size)
	leave() // now that it is on the way
	select {
	case err := <-sent:
		t.Fatalf("it was over before the relay had read it: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if rest, err := io.Copy(io.Discard, message); err != nil || rest != size-1 {
		t.Fatalf("%d bytes arrived: %v", rest+1, err)
	}
	if err := <-sent; err != nil {
		t.Error(err)
	}
}

// begun waits for a message that is no JSON and reads only its first byte. The rest is still on its way.
func (w wire) begun(t *testing.T, size int64) io.Reader {
	t.Helper()
	w.ws.SetReadLimit(size + 1)
	for first := make([]byte, 1); ; {
		_, message, err := w.ws.Reader(t.Context())
		if err != nil {
			t.Fatalf("the connection ended: %v", err)
		}
		if _, err = io.ReadFull(message, first); err != nil {
			t.Fatal(err)
		}
		if first[0] != '{' {
			return message
		}
		_, _ = io.Copy(io.Discard, message) // signs of life come first
	}
}

// A relay that answers a call before it has read it does not hold the caller past the limit.
func TestAnAnswerBeforeTheCall(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	w := s.connect(t, id, key) // reads nothing but the beginning of the message that fills the line
	go w.keepAlive(t.Context())
	c := s.next(t)
	// The line is full, so the call gets its turn and then hangs.
	const size = 32 << 20
	go func() { _ = c.wire.ws.Write(t.Context(), websocket.MessageText, make([]byte, size)) }()
	w.begun(t, size)
	short, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	time.AfterFunc(50*time.Millisecond, func() {
		_ = w.send(t.Context(), message{Kind: kindResult, ID: 1, Result: &Result{Texts: []string{"too early"}}})
	})
	start := time.Now()
	_, err := call(c, short, "echo", "")
	wantErr(t, err, ErrTimeLimit)
	if took := time.Since(start); took > fast.write/2 {
		t.Errorf("it took %s", took)
	}
}

// Many results on a slow line all arrive, and whoever leaves does not end the others' calls.
func TestResultsOnASlowLine(t *testing.T) {
	slow := fast // for a slow computer, which also needs its time for each message
	slow.write, slow.silence = 10*time.Second, time.Minute
	var runs atomic.Int64
	server, over, _ := answering(t, t.Context(), slow, func(context.Context, Call) Result {
		runs.Add(1)
		return Result{Texts: []string{strings.Repeat("x", MaxResult)}}
	})
	server.ws.SetReadLimit(toServer)
	ask := func(first uint64) {
		t.Helper()
		runs.Store(0)
		for n := range uint64(MaxCalls) {
			if err := server.ask(t, first+n, "echo", `{}`, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
		for runs.Load() < MaxCalls {
			time.Sleep(time.Millisecond)
		}
	}
	result := func() uint64 {
		t.Helper()
		for {
			m, err := server.receive(t.Context(), slow.silence)
			if err != nil {
				t.Fatalf("%v, %v", err, <-over)
			}
			if m.Kind == kindResult {
				return m.ID
			}
		}
	}

	ask(1)
	for range MaxCalls { // together this takes longer than one message may
		time.Sleep(slow.write / 8)
		result()
	}

	const last = 100 + MaxCalls - 1
	ask(100)
	for id := uint64(100); id < last; id++ { // one of them is on the line now
		if err := server.send(t.Context(), message{Kind: kindCancel, ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(slow.write / 8)
	for result() != last {
	}
}

// answering is a relay that is connected already, seen from a server that does what it wants.
func answering(t *testing.T, ctx context.Context, times times, run func(context.Context, Call) Result) (server wire, over, refused chan error) {
	t.Helper()
	refused = make(chan error, 1000)
	ends := make(chan wire, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ws, err := websocket.Accept(w, r, nil); err == nil {
			ends <- newWire(ws, times)
			<-r.Context().Done()
		}
	}))
	t.Cleanup(ts.Close)
	ws, _, err := websocket.Dial(t.Context(), ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	server = soon(t, ends)
	go server.keepAlive(t.Context())
	r := &Relay{Tools: readTools, Log: slog.New(slog.DiscardHandler), times: times, Run: run, Refused: func(c Call, why error) {
		refused <- why
	}}
	over = make(chan error, 1)
	go func() { over <- r.answer(ctx, newWire(ws, times)) }()
	return server, over, refused
}

func (w wire) ask(t *testing.T, id uint64, tool, args string, limit time.Duration) error {
	t.Helper()
	return w.send(t.Context(), message{Kind: kindCall, ID: id, Tool: tool, Args: json.RawMessage(args), LimitMS: limit.Milliseconds(), Person: &alice, Connection: &claude})
}

func TestTheRelayKeepsTheLimits(t *testing.T) {
	x := &tools{ended: make(chan error, 100)}
	left := make(chan time.Duration, 1)
	server, over, refused := answering(t, t.Context(), fast, func(ctx context.Context, c Call) Result {
		if string(c.Args) == `"time"` {
			end, _ := ctx.Deadline()
			left <- time.Until(end)
		}
		return x.run(ctx, c)
	})
	ask := func(id uint64, tool, args string, limit time.Duration) {
		t.Helper()
		if err := server.ask(t, id, tool, args, limit); err != nil {
			t.Fatal(err)
		}
	}

	ask(1, "echo", `"time"`, 10*time.Hour)
	if d := soon(t, left); d > MaxLimit {
		t.Errorf("a call may take %v", d)
	}
	server.want(t, kindResult)

	// What a tool returns after its time is not a result.
	ask(2, "slow", `{}`, 50*time.Millisecond)
	if m := server.want(t, kindError); m.ID != 2 || m.Reason != reasonOf(ErrTimeLimit) {
		t.Errorf("after the time limit: %+v", m)
	}
	wantErr(t, soon(t, x.ended), ErrTimeLimit)

	for n := range uint64(MaxCalls) {
		ask(10+n, "slow", `{}`, time.Minute)
	}
	// The place of the call before is free a moment after its answer. Until all these calls run,
	// the next one could take that place.
	for end := time.Now().Add(5 * time.Second); x.now.Load() < MaxCalls; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d calls run", x.now.Load())
		}
	}
	ask(50, "echo", `{}`, time.Minute)
	if m := server.want(t, kindError); m.ID != 50 || m.Reason != reasonOf(ErrBusy) {
		t.Errorf("one call too many: %+v", m)
	}
	wantErr(t, soon(t, refused), ErrBusy)
	// A canceled call makes room, and sends nothing any more.
	if err := server.send(t.Context(), message{Kind: kindCancel, ID: 10}); err != nil {
		t.Fatal(err)
	}
	wantErr(t, soon(t, x.ended), ErrCanceled)
	ask(51, "echo", `{}`, time.Minute)
	if m := server.want(t, kindResult); m.ID != 51 {
		t.Errorf("after the cancel: %+v", m)
	}

	// The same number twice is a broken server.
	runs := x.runs.Load()
	ask(11, "echo", `{}`, time.Minute)
	wantErr(t, soon(t, over), ErrMessage)
	if x.runs.Load() != runs {
		t.Error("the second call with the same number ran")
	}
}

// A call keeps its place until it has stopped and its result is out, whatever the server does.
func TestACallKeepsItsPlace(t *testing.T) {
	// A server that cancels each call at once, while the calls take a moment to stop.
	x := &tools{ended: make(chan error, 200), stopping: 50 * time.Millisecond}
	server, _, _ := answering(t, t.Context(), fast, x.run)
	for id := range uint64(100) {
		if err := server.ask(t, id+1, "slow", `{}`, time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := server.send(t.Context(), message{Kind: kindCancel, ID: id + 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := server.ask(t, 500, "echo", `{}`, time.Minute); err != nil {
		t.Fatal(err)
	}
	for id := uint64(0); id != 500; { // the answer to the last one, after all others were read
		m, err := server.receive(t.Context(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		id = m.ID
	}
	if most := x.most.Load(); most > MaxCalls {
		t.Errorf("%d calls ran at the same time", most)
	}

	// Only a few calls wait for a place. When the relay itself stops, the running ones learn why.
	patient := fast
	patient.place = time.Minute
	ctx, stop := context.WithCancel(t.Context())
	x = &tools{ended: make(chan error, 200)}
	server, over, refused := answering(t, ctx, patient, x.run)
	for id := range uint64(2*MaxCalls + 1) {
		if err := server.ask(t, id+1, "slow", `{}`, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if m := server.want(t, kindError); m.ID != 2*MaxCalls+1 || m.Reason != reasonOf(ErrBusy) {
		t.Errorf("one waiting call too many: %+v", m)
	}
	wantErr(t, soon(t, refused), ErrBusy)
	stop()
	soon(t, over)
	for range 2 * MaxCalls { // each is heard of once, whether it got a place or still waited
		select {
		case err := <-x.ended:
			wantErr(t, err, ErrDisconnected)
		case err := <-refused:
			wantErr(t, err, ErrDisconnected)
		case <-time.After(5 * time.Second):
			t.Fatal("nobody heard of a call")
		}
	}

	// A server that never reads a result.
	var runs atomic.Int64
	server, over, _ = answering(t, t.Context(), fast, func(context.Context, Call) Result {
		runs.Add(1)
		return Result{Texts: []string{strings.Repeat("x", MaxResult)}}
	})
	for id := range uint64(200) {
		if server.ask(t, id+1, "echo", `{}`, time.Minute) != nil {
			break // the relay has given up
		}
	}
	soon(t, over)
	if n := runs.Load(); n > 2*MaxCalls { // a few fit into the buffers of the network
		t.Errorf("%d results for a server that reads none", n)
	}
}

func TestParseLimitsTheArguments(t *testing.T) {
	for size, want := range map[int]error{MaxArgs: nil, MaxArgs + 1: ErrMessage} {
		data, err := json.Marshal(message{Kind: kindCall, ID: 1, Tool: "echo", Args: json.RawMessage(`"` + strings.Repeat("x", size-2) + `"`), LimitMS: 1, Person: &alice, Connection: &claude})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parse(data); !errors.Is(err, want) {
			t.Errorf("%d bytes: %v, want %v", size, err, want)
		}
	}
}

// Neither end calls a tool that was not offered or that writes, whatever the other end says.
func TestOnlyOfferedToolsThatRead(t *testing.T) {
	x := &tools{ended: make(chan error, 1)}
	r := &Relay{Tools: append([]Tool{{Name: "reboot", Access: "write"}}, readTools...), Run: x.run}
	var refused []string
	r.Refused = func(c Call, why error) { refused = append(refused, c.Tool+": "+why.Error()) }
	for _, tool := range []string{"reboot", "other"} {
		if m := r.run(t.Context(), message{ID: 1, Tool: tool, LimitMS: 1000, Person: &alice, Connection: &claude}); m.Reason != "unknown_tool" || x.runs.Load() != 0 {
			t.Errorf("the relay ran %s: %+v", tool, m)
		}
		_, err := call(&Conn{Tools: r.Tools}, t.Context(), tool, "")
		wantErr(t, err, ErrUnknownTool)
	}
	if want := []string{"reboot: " + ErrUnknownTool.Error(), "other: " + ErrUnknownTool.Error()}; !slices.Equal(refused, want) {
		t.Errorf("refused %q, want %q", refused, want)
	}
}

func TestBrokenAnswersEndTheCalls(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	for _, what := range []string{"huge", "null", `{"kind":"result","id":1}`, `{"kind":"error","id":1}`,
		`{"kind":"result","id":1,"result":{"texts":["` + strings.Repeat("x", MaxResult) + `","x"]}}`,
		`{"kind":"result","id":1,"result":{"texts":["x"],"device":"` + strings.Repeat("x", maxName+1) + `"}}`} {
		w := s.connect(t, id, key)
		go w.keepAlive(t.Context()) // so that only the message can end the connection
		c := s.next(t)
		waiting := make(chan error, 1)
		go func() { _, err := call(c, t.Context(), "slow", ""); waiting <- err }()
		w.want(t, kindCall)
		go send(t, w, what)
		wantErr(t, soon(t, waiting), ErrDisconnected)
	}
	// The other way round, the relay runs nothing.
	x, c := s.calls(t)
	for _, what := range []string{`{"kind":"call","id":7,"tool":"echo"}`, `{"kind":"call","id":7,"tool":"echo","limit_ms":9,"person":{"id":"a","name":"b"}}`, `{"kind":"cancel"}`} {
		send(t, c.wire, what)
		c = s.next(t)
	}
	if x.runs.Load() != 0 {
		t.Errorf("%d calls ran", x.runs.Load())
	}
}

// The server knows the devices soon after the relay connected, and hears of changes.
func TestDevices(t *testing.T) {
	s := newSite(t)
	since := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	var checks atomic.Int64
	s.relay(t, func(r *Relay) {
		r.Devices = func(context.Context) []Device {
			fw := Device{Name: "fw", Type: "FortiGate", Address: "10.0.0.1", Version: "v8.0.1", Reachable: checks.Add(1) < 5, Since: since, Problem: "no answer", Note: "untested"}
			switch checks.Load() { // the relay keeps lists to itself that would end the connection
			case 2:
				return slices.Repeat([]Device{fw}, MaxDevices+1)
			case 3:
				return []Device{{Name: "fw"}}
			}
			return []Device{fw}
		}
	})
	c := s.next(t)
	for _, reachable := range []bool{true, false} {
		want := Device{"fw", "FortiGate", "10.0.0.1", "v8.0.1", reachable, since, "no answer", "untested"}
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			list, at := c.Devices()
			if len(list) == 1 && list[0] == want && time.Since(at) < time.Minute {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("the server knows %+v from %s, want %+v", list, at, want)
			}
		}
	}
	if len(s.gone) != 0 {
		t.Error("the connection ended")
	}
}

func TestABrokenListOfDevicesEndsTheConnection(t *testing.T) {
	good := Device{Name: "fw", Type: "FortiGate", Since: time.Now()}
	long, nameless, timeless, talks, notes := good, good, good, good, good
	talks.Problem, notes.Note = strings.Repeat("x", MaxDeviceText+1), strings.Repeat("x", MaxDeviceText+1)
	long.Address, nameless.Name, timeless.Since = strings.Repeat("x", maxName+1), "", time.Time{}
	lists := map[string][]Device{"long": {good, long}, "nameless": {nameless}, "timeless": {timeless}, "a long problem": {talks}, "a long note": {notes}, "many": slices.Repeat([]Device{good}, MaxDevices+1)}
	for name, change := range map[string]func(*Device){
		"a line end in the name":            func(d *Device) { d.Name = "fw\nfw2" },
		"a hidden character in the type":    func(d *Device) { d.Type = "Forti\u200bGate" },
		"a terminal command in the address": func(d *Device) { d.Address = "10.0.0.1\x1b[2K" },
		"a line separator in the version":   func(d *Device) { d.Version = "v7\u2028v8" },
		"text turned around in the problem": func(d *Device) { d.Problem = "no \u202eanswer" },
		"a paragraph end in the note":       func(d *Device) { d.Note = "untested\u2029" },
		"an empty letter":                   func(d *Device) { d.Name = "fw\u3164" },
		"an empty Braille pattern":          func(d *Device) { d.Name = "fw\u2800" },
		"a variation selector":              func(d *Device) { d.Name = "fw\ufe0f" },
		"another kind of space":             func(d *Device) { d.Type = "Forti\u00a0Gate" },
		"a space at the end of the name":    func(d *Device) { d.Name = "fw " },
		"two spaces in the name":            func(d *Device) { d.Name = "fw  2" },
	} {
		bad := good
		change(&bad)
		lists[name] = []Device{good, bad}
	}
	for name, list := range lists {
		s := newSite(t)
		id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		s.dir.set(id, key.Public().(ed25519.PublicKey))
		w := s.connect(t, id, key)
		go w.keepAlive(t.Context()) // so that only the message can end the connection
		c := s.next(t)
		if err := w.send(t.Context(), message{Kind: kindDevices, Devices: list}); err != nil {
			t.Fatal(err)
		}
		if soon(t, s.gone) != c {
			t.Errorf("%s: another connection ended", name)
		}
		if got, _ := c.Devices(); got != nil {
			t.Errorf("%s: the server kept %d devices", name, len(got))
		}
	}
}
