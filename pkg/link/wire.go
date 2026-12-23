// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/coder/websocket"
)

// times are the waiting times of one end. Tests use shorter ones.
type times struct {
	first    time.Duration // for everything before the first call
	write    time.Duration // for sending one message
	ping     time.Duration // between two signs of life
	silence  time.Duration // without a message, the connection counts as lost
	place    time.Duration // for a place among the running calls
	pause    time.Duration // before the relay connects again, the first time
	maxPause time.Duration // the longest
	devices  time.Duration // between two lists of devices
	stable   time.Duration // a connection that held this long starts with a short pause again
}

var normal = times{
	first: 10 * time.Second, write: 20 * time.Second, ping: 30 * time.Second, silence: 75 * time.Second, place: 2 * time.Second,
	pause: time.Second, maxPause: 5 * time.Minute, stable: time.Minute, devices: time.Minute,
}

// wire sends and receives messages. Any number of goroutines may send, one receives.
type wire struct {
	ws    *websocket.Conn
	times times
	turn  chan struct{} // holds one while a message goes out
}

func newWire(ws *websocket.Conn, t times) wire { return wire{ws, t, make(chan struct{}, 1)} }

// errNotSent says that ctx ended while a message waited for its turn.
var errNotSent = errors.New("link: not sent")

// encode writes <, > and & as they are. Written as \u003c they would take six times the space,
// and arguments within the limit would become a message that is too large.
func encode(m message) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(m)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// send waits for its turn until ctx ends. A message whose turn has come goes out whole, also
// when ctx ends or its time is up: half a message would end the connection for everybody.
func (w wire) send(ctx context.Context, m message) error {
	data, err := encode(m)
	if err != nil {
		return fmt.Errorf("link: %w", err)
	}
	return w.sendRaw(ctx, data)
}

func (w wire) sendRaw(ctx context.Context, data []byte) error {
	if ctx.Err() != nil {
		return errNotSent
	}
	select {
	case w.turn <- struct{}{}:
		defer func() { <-w.turn }()
	case <-ctx.Done():
		return errNotSent
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), w.times.write)
	defer cancel()
	return w.ws.Write(ctx, websocket.MessageText, data)
}

// receive waits for a whole message. One that never ends counts as silence.
func (w wire) receive(ctx context.Context, wait time.Duration) (message, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	kind, data, err := w.ws.Read(ctx)
	if errors.Is(err, websocket.ErrMessageTooBig) {
		return message{}, ErrTooLarge
	}
	if err != nil {
		return message{}, err
	}
	if kind != websocket.MessageText {
		return message{}, fmt.Errorf("%w: not a text", ErrMessage)
	}
	return parse(data)
}

// keepAlive sends a sign of life until ctx ends, so that both ends notice a lost
// connection and nothing on the way closes a quiet one.
func (w wire) keepAlive(ctx context.Context) {
	t := time.NewTicker(w.times.ping)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w.send(ctx, message{Kind: kindPing}) != nil {
				_ = w.ws.CloseNow()
				return
			}
		}
	}
}
