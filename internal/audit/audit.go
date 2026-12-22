// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package audit writes the relay's local audit file: one JSON event per line,
// each holding the SHA-256 of the one before, so a deleted or edited line
// breaks the chain. Hashes are taken over canonical JSON (RFC 8785).
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gowebpki/jcs"
)

// Genesis is the prev_hash of the first event in a file.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Event is one audit line.
type Event struct {
	Seq          int64           `json:"seq"`
	Time         time.Time       `json:"time"`
	RelayVersion string          `json:"relay_version"`
	Client       string          `json:"client,omitempty"`
	Person       *Party          `json:"person,omitempty"`
	Connection   *Party          `json:"connection,omitempty"`
	Tool         string          `json:"tool"`
	Access       string          `json:"access"`
	Args         json.RawMessage `json:"args,omitempty"`
	Decision     string          `json:"decision"`
	Reason       string          `json:"reason,omitempty"`
	Outcome      string          `json:"outcome"`
	Error        string          `json:"error,omitempty"`
	ResultBytes  int             `json:"result_bytes"`
	ResultSHA256 string          `json:"result_sha256,omitempty"`
	Removed      int             `json:"removed,omitempty"`
	Truncated    bool            `json:"truncated,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
	LeftOut      int             `json:"left_out,omitempty"` // denied calls that have no line of their own
	PrevHash     string          `json:"prev_hash"`
	Hash         string          `json:"hash"`
}

// Party is the person, or the connection of an AI client, a call from a Besfort server
// names. The server says so; the relay cannot check it.
type Party struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Decisions and outcomes.
const (
	Allowed  = "allowed"
	Denied   = "denied"
	OK       = "ok"
	Failed   = "error"
	Canceled = "canceled"
)

// Log appends events to one file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	seq  int64
	prev string
	now  func() time.Time
}

// Open opens or creates the audit file at path and checks the whole chain.
// A broken chain is an error: the relay does not append to a file it cannot trust.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	n, last, err := VerifyFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("audit: %s: %w (move the file aside to start a new chain)", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	l := &Log{f: f, seq: n, prev: Genesis, now: func() time.Time { return time.Now().UTC() }}
	if last != "" {
		l.prev = last
	}
	return l, nil
}

// Append fills in seq, time and hashes, then writes and syncs the event.
func (l *Log) Append(e Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return e, errors.New("audit: log is closed")
	}
	e.Seq = l.seq + 1
	if e.Time.IsZero() {
		e.Time = l.now()
	}
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	e.PrevHash = l.prev
	h, err := Hash(e)
	if err != nil {
		return e, err
	}
	e.Hash = h
	line, err := json.Marshal(e)
	if err != nil {
		return e, fmt.Errorf("audit: %w", err)
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return e, fmt.Errorf("audit: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return e, fmt.Errorf("audit: %w", err)
	}
	l.seq, l.prev = e.Seq, e.Hash
	return e, nil
}

// Fits reports whether arguments are clean JSON, as every event has to be.
func Fits(args json.RawMessage) bool {
	_, err := Hash(Event{Args: args})
	return err == nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Hash returns the SHA-256 of the event's canonical JSON with the hash field empty.
func Hash(e Event) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	// Drop the empty hash member so the hashed form never contains it.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	delete(m, "hash")
	b, err = json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	c, err := jcs.Transform(b)
	if err != nil {
		return "", fmt.Errorf("audit: canonical json: %w", err)
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyFile checks every line of an audit file. It returns the number of
// events and the hash of the last one.
func VerifyFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	return Verify(f)
}

// Verify checks a stream of audit lines.
func Verify(r io.Reader) (int64, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	prev := Genesis
	var n int64
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(text), &e); err != nil {
			return n, prev, fmt.Errorf("line %d: not an audit event: %w", line, err)
		}
		if e.Seq != n+1 {
			return n, prev, fmt.Errorf("line %d: sequence %d, expected %d (a line is missing)", line, e.Seq, n+1)
		}
		if e.PrevHash != prev {
			return n, prev, fmt.Errorf("line %d: prev_hash does not match the line before", line)
		}
		h, err := Hash(e)
		if err != nil {
			return n, prev, fmt.Errorf("line %d: %w", line, err)
		}
		if h != e.Hash {
			return n, prev, fmt.Errorf("line %d: hash does not match its content (the line was changed)", line)
		}
		n, prev = e.Seq, e.Hash
	}
	if err := sc.Err(); err != nil {
		return n, prev, err
	}
	if n == 0 {
		return 0, "", nil
	}
	return n, prev, nil
}
