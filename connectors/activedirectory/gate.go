// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	maxAnswerBytes  = 512 << 20 // for one tool call
	maxMessageBytes = 4 << 20   // for one object. A group with 5,000 members, the most at once, needs about 1 MB
	maxParts        = 20_000    // in one message. Such a group has about 5,000
	// In all answers to one request. That is a page of 1,000 accounts at most, or one group.
	maxPageParts = 300_000 // such a page has about 80,000
	maxPageBytes = 32 << 20
	maxObjects   = 300_000 // for one tool call
	maxGroups    = 5000    // inside a group, on all levels
	maxNesting   = 16      // answers and the relay's own filters need less than ten levels
	// Before the sign-in anybody can be at the other end, and its answer is short.
	maxBeforeSignIn = 64 << 10
	maxControls     = 64 << 10 // what stands behind an answer, such as the place of the next page
)

var (
	errPartTooLarge  = fmt.Errorf("%w: one part of it is larger than %d MB, the most the relay reads", ErrIncomplete, maxMessageBytes>>20)
	errTooLarge      = fmt.Errorf("%w: it is larger than %d MB, the most the relay reads", ErrIncomplete, maxAnswerBytes>>20)
	errTooManyParts  = fmt.Errorf("%w: one object has more than %d values, the most the relay reads", ErrIncomplete, maxParts)
	errTooManyInPage = fmt.Errorf("%w: one page of it has more than %d values, the most the relay reads", ErrIncomplete, maxPageParts)
	errLargePage     = fmt.Errorf("%w: one page of it is larger than %d MB, the most the relay reads", ErrIncomplete, maxPageBytes>>20)
	errTooManyThings = fmt.Errorf("%w: it has more than %d objects, the most the relay reads", ErrIncomplete, maxObjects)
	errLongSignIn    = errors.New("the answer to the sign-in is too long for a domain controller")
	errNotLDAP       = errors.New("the answer was not LDAP")
	errTooManyLevels = errors.New("the answer was not LDAP: it has too many levels")
)

// gate is the connection to the domain controller. Everything the relay sends passes it, and it
// hands over only whole messages in the plain form of LDAP and within the limits above.
type gate struct {
	net.Conn
	limit    int         // bytes the relay reads after the sign-in
	signedIn atomic.Bool // before that the limits are much lower

	// In the answers since the last request.
	parts, bytes atomic.Int64

	read    int    // bytes so far
	message []byte // the rest of the one that is handed over now

	mu     sync.Mutex
	reason error // why the gate closed the connection
}

func (g *gate) Write(p []byte) (int, error) {
	if !allowed(p) {
		return 0, g.shut(ErrNotReadOnly)
	}
	g.parts.Store(0)
	g.bytes.Store(0)
	return g.Conn.Write(p)
}

func (g *gate) Read(p []byte) (int, error) {
	if len(g.message) == 0 {
		var err error
		if g.message, err = g.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, g.message)
	g.message = g.message[n:]
	return n, nil
}

// next reads one message and looks at its form.
func (g *gate) next() ([]byte, error) {
	head := make([]byte, 6) // the most that the kind and the length need
	if _, err := io.ReadFull(g.Conn, head[:2]); err != nil {
		return nil, err
	}
	n := 2
	if head[1] > 0x80 && head[1] <= 0x84 {
		n += int(head[1] & 0x7f)
		if _, err := io.ReadFull(g.Conn, head[2:n]); err != nil {
			return nil, err
		}
	}
	start, size, ok := header(head[:n])
	if !ok || head[0] != 0x30 {
		return nil, g.shut(errNotLDAP)
	}
	most, tooMuch := maxBeforeSignIn, errLongSignIn
	if g.signedIn.Load() {
		if most, tooMuch = g.limit, errTooLarge; size > maxMessageBytes {
			return nil, g.shut(errPartTooLarge)
		}
	}
	if g.read += start + size; g.read > most {
		return nil, g.shut(tooMuch)
	}
	if g.bytes.Add(int64(start+size)) > maxPageBytes {
		return nil, g.shut(errLargePage)
	}
	// It grows with what arrives, not with what is announced.
	in := bytes.NewBuffer(head[:start:start])
	if n, err := io.CopyN(in, g.Conn, int64(size)); n < int64(size) {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	message := in.Bytes()
	parts, err := wellFormed(message[start:])
	if err == nil && g.parts.Add(int64(parts)) > maxPageParts {
		err = errTooManyInPage
	}
	if err != nil {
		return nil, g.shut(err)
	}
	return message, nil
}

func (g *gate) shut(reason error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reason == nil {
		g.reason = reason
	}
	_ = g.Close()
	return reason
}

func (g *gate) why() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reason
}

// header reads the kind and the length of one part. LDAP uses only the plain forms (RFC 4511,
// section 5.1): a kind in one byte and a length that is given.
func header(b []byte) (start, size int, ok bool) {
	if len(b) < 2 || b[0]&0x1f == 0x1f || b[1] == 0x80 || b[1] > 0x84 {
		return 0, 0, false
	}
	if b[1] < 0x80 {
		return 2, int(b[1]), true
	}
	start = 2 + int(b[1]&0x7f)
	if len(b) < start {
		return 0, 0, false
	}
	var n uint32
	for _, c := range b[2:start] {
		n = n<<8 | uint32(c)
	}
	return start, int(n), n <= maxMessageBytes*2 // more is refused anyway, and this fits into every int
}

// wellFormed counts the parts of a message without decoding it. It looks at the number, the answer
// and the controls behind it.
func wellFormed(b []byte) (parts int, err error) {
	for i := 0; len(b) > 0; i++ {
		start, size, ok := header(b)
		if !ok || size > len(b)-start || i > 2 {
			return 0, errNotLDAP
		}
		if i == 2 && size > maxControls {
			return 0, errNotLDAP
		}
		if err := count(b[:start+size], 1, &parts); err != nil {
			return 0, err
		}
		b = b[start+size:]
	}
	return parts, nil
}

func count(b []byte, level int, parts *int) error {
	if level >= maxNesting {
		return errTooManyLevels
	}
	for len(b) > 0 {
		if *parts++; *parts > maxParts {
			return errTooManyParts
		}
		start, size, ok := header(b)
		if !ok || size > len(b)-start {
			return errNotLDAP
		}
		if b[0]&0x20 != 0 { // it holds others
			if err := count(b[start:start+size], level+1, parts); err != nil {
				return err
			}
		}
		b = b[start+size:]
	}
	return nil
}
