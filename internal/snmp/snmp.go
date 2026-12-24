// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package snmp reads values from network devices over SNMP. It knows the three requests that
// read (Get, GetNext and GetBulk) and has no code for the one that changes something.
//
// It speaks SNMPv2c, which sends the community and all answers readable over the network.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"
)

var (
	// ErrIncomplete says that a part of the answer is missing, so none of it is used.
	ErrIncomplete = errors.New("the answer is not complete")
	// ErrNoAnswer says that the device sent nothing in time.
	ErrNoAnswer = errors.New("the device did not answer in time")
)

// Config says how to reach one device.
type Config struct {
	Address string // host[:port]. The usual port is 161
	// Community is what the device wants to hear before it answers. It is no real protection.
	Community string
	Timeout   time.Duration // for one request, with everything that is sent again
}

const (
	attempts       = 3
	defaultTimeout = 10 * time.Second
	maxRows        = 500_000  // in one session
	maxBytes       = 64 << 20 // in one session
	repetitions    = 25       // rows in one answer
	maxMessage     = 65507    // the most a UDP datagram holds
)

// Client reads one device.
type Client struct {
	cfg      Config
	maxRows  int
	maxBytes int
}

// NewClient checks the config. It does not contact the device.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Address == "" {
		return nil, errors.New("the address is missing")
	}
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		cfg.Address = net.JoinHostPort(strings.Trim(cfg.Address, "[]"), "161")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Community == "" {
		return nil, errors.New("the community is missing")
	}
	return &Client{cfg: cfg, maxRows: maxRows, maxBytes: maxBytes}, nil
}

// Session is one run of questions to a device. It must not be used by several goroutines at once.
type Session struct {
	c     *Client
	ctx   context.Context
	conn  net.Conn
	stop  func() bool
	in    []byte
	rows  int
	bytes int
}

// Open starts a session. The device hears nothing of it until the first question.
func (c *Client) Open(ctx context.Context) (*Session, error) {
	conn, err := (&net.Dialer{Timeout: c.cfg.Timeout}).DialContext(ctx, "udp", c.cfg.Address)
	if err != nil {
		return nil, errors.New("the address of the device can't be found or reached")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return &Session{c: c, ctx: ctx, conn: conn, stop: stop, in: make([]byte, maxMessage+1)}, nil
}

// Close ends the session.
func (s *Session) Close() {
	s.stop()
	_ = s.conn.Close()
}

// Get reads single values. The answer has one row for each name, in the same order.
func (s *Session) Get(names ...OID) ([]Row, error) {
	rows, err := s.ask(request{kind: getRequest, names: names})
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(rows, names, func(r Row, o OID) bool { return slices.Equal(r.OID, o) }) {
		return nil, fmt.Errorf("%w: the device answered something else than it was asked", ErrIncomplete)
	}
	return rows, nil
}

// Walk reads everything below table and calls each with the rest of the name. A table that the
// device doesn't have, or that the user may not read, has no rows. A row can be without a value,
// see [Value.Exists]. After an error, the rows that each got so far are not the whole table.
func (s *Session) Walk(table OID, each func(index OID, v Value) error) error {
	from, count := table, int64(repetitions)
	for {
		rows, err := s.ask(request{kind: getBulk, names: []OID{from}, repetitions: count})
		if (errors.Is(err, statusError(tooBig)) || errors.Is(err, statusError(general))) && count > 1 {
			count /= 2 // so many rows don't fit, which Net-SNMP calls a general error
			continue
		}
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return fmt.Errorf("%w: the device stopped in the middle of a table", ErrIncomplete)
		}
		for _, r := range rows {
			if r.Value.Kind == endOfView || !r.OID.In(table) && slices.Compare(r.OID, table) > 0 {
				return nil
			}
			if slices.Compare(r.OID, from) <= 0 {
				return fmt.Errorf("%w: the device repeats itself", ErrIncomplete)
			}
			if s.rows++; s.rows > s.c.maxRows {
				return fmt.Errorf("%w: it has more than %d rows, the most the relay reads at once", ErrIncomplete, s.c.maxRows)
			}
			if err := each(r.OID[len(table):], r.Value); err != nil {
				return err
			}
			from = r.OID
		}
	}
}

// ask sends a request, again if needed, and returns the rows of the answer.
func (s *Session) ask(r request) ([]Row, error) {
	r.id = int64(rand.Int32()) //nolint:gosec // it only tells answers apart
	pdu, err := r.encode()
	if err != nil {
		return nil, err
	}
	message := wrap(tagSequence, integer(1), octets([]byte(s.c.cfg.Community)), pdu)
	return exchange(s, message, func(in []byte) ([]Row, error) { return s.readV2(in, r.id) })
}

// errNotMine is a reason to go on, which never leaves this package.
var errNotMine = errors.New("an answer to another request")

// exchange sends the message until read accepts an answer or the time is over.
func exchange[T any](s *Session, message []byte, read func([]byte) (T, error)) (none T, err error) {
	for range attempts {
		if _, err := s.conn.Write(message); err != nil && s.ctx.Err() == nil {
			return none, errClosed
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(s.c.cfg.Timeout / attempts))
		for {
			n, err := s.conn.Read(s.in)
			var timeout net.Error
			switch {
			case s.ctx.Err() != nil:
				return none, s.ctx.Err()
			case errors.As(err, &timeout) && timeout.Timeout():
			case err != nil:
				return none, errClosed
			}
			if err != nil {
				break
			}
			if s.bytes += n; s.bytes > s.c.maxBytes {
				return none, fmt.Errorf("%w: it is larger than %d MB, the most the relay reads at once", ErrIncomplete, s.c.maxBytes>>20)
			}
			got, err := read(s.in[:n])
			if !errors.Is(err, errNotMine) {
				return got, err
			}
		}
	}
	return none, ErrNoAnswer
}

var errClosed = errors.New("nothing answers at this address and port: is SNMP switched on there?")

func (s *Session) readV2(in []byte, id int64) ([]Row, error) {
	outer := &reader{in}
	all, err := outer.within(tagSequence)
	if err != nil || len(outer.rest) > 0 {
		return nil, errMalformed
	}
	if _, err := all.number(1, 1); err != nil {
		return nil, err
	}
	if community, err := all.expect(tagOctets); err != nil || string(community) != s.c.cfg.Community {
		return nil, errMalformed
	}
	a, err := readPDU(all)
	return finish(a, err, id)
}

func finish(a answer, err error, id int64) ([]Row, error) {
	if (err == nil || errors.As(err, new(statusError))) && a.id != id {
		return nil, errNotMine
	}
	if err == nil && a.kind != tagResponse {
		err = errMalformed
	}
	return a.rows, err
}
