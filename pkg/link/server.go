// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Directory is where a server keeps its relays and codes.
type Directory interface {
	// Enroll uses up a one-time code and keeps the public key of the new relay. It
	// returns the relay's id, or [ErrBadCode]. Two calls with the same code at the
	// same moment must not both succeed.
	Enroll(ctx context.Context, code string, key ed25519.PublicKey, name string) (relay string, err error)
	// Key returns the public key of a relay, or [ErrUnknownRelay].
	Key(ctx context.Context, relay string) (ed25519.PublicKey, error)
}

// Server is the server's end. It answers at [EnrollPath] and [LinkPath].
type Server struct {
	// Address is the server's own address, such as https://besfort.example.com. Relays
	// sign it, so it comes from the settings and never from a request.
	Address   string
	Directory Directory
	// Connected gets every new connection. A relay has one at a time: a new one ends the
	// one before. When the relay is gone, ctx ends. When
	// Connected returns, the connection ends.
	Connected func(ctx context.Context, c *Conn)
	Log       *slog.Logger

	times times
	open  *seats
}

// Handler returns the handler for both addresses.
func (s *Server) Handler() (http.Handler, error) {
	address, err := Address(s.Address)
	if err != nil {
		return nil, err
	}
	if s.Directory == nil || s.Connected == nil {
		return nil, errors.New("link: a server needs a directory and something that takes the connections")
	}
	c := *s
	c.Address = address
	if c.times == (times{}) {
		c.times = normal
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	c.open = &seats{taken: map[string]*Conn{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+EnrollPath, c.enroll)
	mux.HandleFunc("GET "+LinkPath, c.link)
	return mux, nil
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	answer := func(status int, e enrollment) {
		e.Protocol = Protocol
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(e)
	}
	// Size and time are limited, because everybody can send this request.
	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.times.first)); err != nil {
		s.Log.ErrorContext(r.Context(), "the time of a request cannot be limited", "err", err)
		answer(http.StatusInternalServerError, enrollment{Reason: reasonOf(ErrFailed)})
		return
	}
	var e enrollment
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, firstBytes))
	if err != nil || json.Unmarshal(data, &e) != nil {
		answer(http.StatusBadRequest, enrollment{Reason: reasonOf(ErrFailed)})
		return
	}
	if e.Protocol != Protocol {
		answer(http.StatusUpgradeRequired, enrollment{Reason: reasonOf(ErrVersion)})
		return
	}
	if !named(e.Code) || !named(e.Name) || len(e.PublicKey) != ed25519.PublicKeySize {
		answer(http.StatusForbidden, enrollment{Reason: reasonOf(ErrBadCode)})
		return
	}
	id, err := s.Directory.Enroll(r.Context(), e.Code, e.PublicKey, e.Name)
	switch {
	case errors.Is(err, ErrBadCode):
		answer(http.StatusForbidden, enrollment{Reason: reasonOf(ErrBadCode)})
	case err != nil:
		s.Log.ErrorContext(r.Context(), "a relay could not be connected", "err", err)
		answer(http.StatusServiceUnavailable, enrollment{Reason: reasonOf(ErrFailed)})
	default:
		answer(http.StatusOK, enrollment{Relay: id})
	}
}

func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept has answered
	}
	defer ws.CloseNow() //nolint:errcheck // the connection is over
	// The request's context can have a time limit for ordinary pages.
	ctx, end := context.WithCancelCause(context.WithoutCancel(r.Context()))
	defer end(ErrDisconnected)
	c, err := s.meet(ctx, wire{ws, s.times})
	if err == nil {
		c.end = end
		s.open.enter(c)
		defer s.open.leave(c)
		err = c.hello(ctx, s.times.first)
	}
	if err != nil {
		s.Log.WarnContext(ctx, "a relay was refused", "err", err)
		return
	}
	go c.wire.keepAlive(ctx)
	go c.receive(ctx, s.times.silence)
	s.Connected(ctx, c)
}

// meet finds out who is there. Everything up to then is small and quick.
func (s *Server) meet(ctx context.Context, w wire) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, s.times.first)
	defer cancel()
	w.ws.SetReadLimit(firstBytes)
	challenge := make([]byte, challengeSize)
	_, _ = rand.Read(challenge) // never fails
	if err := w.send(ctx, message{Kind: kindChallenge, Protocol: Protocol, Challenge: challenge}); err != nil {
		return nil, err
	}
	m, err := w.receive(ctx, s.times.first)
	if err != nil {
		return nil, err
	}
	refuse := func(err error) (*Conn, error) {
		_ = w.send(ctx, message{Kind: kindRefused, Reason: reasonOf(err)})
		_ = w.ws.Close(websocket.StatusPolicyViolation, "refused")
		return nil, err
	}
	if m.Kind != kindAuth {
		return nil, fmt.Errorf("%w: expected auth", ErrMessage)
	}
	if m.Protocol != Protocol {
		return refuse(ErrVersion)
	}
	if !named(m.Relay) {
		return refuse(ErrUnknownRelay)
	}
	key, err := s.Directory.Key(ctx, m.Relay)
	if errors.Is(err, ErrUnknownRelay) {
		return refuse(ErrUnknownRelay)
	}
	if err != nil {
		return nil, fmt.Errorf("looking up the relay: %w", err) // the relay tries again later
	}
	if !verify(key, s.Address, m.Relay, challenge, m.Signature) {
		return refuse(ErrSignature)
	}
	return &Conn{Relay: m.Relay, wire: w}, nil
}

// seats holds the one connection of each relay.
type seats struct {
	mu    sync.Mutex
	taken map[string]*Conn
}

func (s *seats) enter(c *Conn) {
	s.mu.Lock()
	before := s.taken[c.Relay]
	s.taken[c.Relay] = c
	s.mu.Unlock()
	if before != nil {
		before.Close()
	}
}

func (s *seats) leave(c *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken[c.Relay] == c {
		delete(s.taken, c.Relay)
	}
}

// Conn is a connected relay.
type Conn struct {
	Relay   string // the relay's id
	Version string // what the relay says about itself
	Tools   []Tool // all of them only read

	wire wire
	end  context.CancelCauseFunc
}

// hello welcomes the relay and takes what it says about itself.
func (c *Conn) hello(ctx context.Context, wait time.Duration) error {
	if err := c.wire.send(ctx, message{Kind: kindWelcome}); err != nil {
		return err
	}
	c.wire.ws.SetReadLimit(toServer)
	m, err := c.wire.receive(ctx, wait)
	if err != nil {
		return err
	}
	if m.Kind != kindHello {
		return fmt.Errorf("%w: expected hello", ErrMessage)
	}
	c.Version, c.Tools = m.Version, m.Tools
	return nil
}

// Close ends the connection.
func (c *Conn) Close() {
	c.end(ErrDisconnected)
	_ = c.wire.ws.CloseNow()
}

func (c *Conn) receive(ctx context.Context, silence time.Duration) {
	defer c.Close()
	for {
		if _, err := c.wire.receive(ctx, silence); err != nil {
			return
		}
	}
}
