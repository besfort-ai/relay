// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
)

// askV3 sends a request with sign-in and encryption, once more after the device has started again.
func (s *Session) askV3(id int64, pdu []byte) ([]Row, error) {
	for again := false; ; again = true {
		e, err := s.engine()
		if err != nil {
			return nil, err
		}
		// A new id for each try, so that a second copy of an answer doesn't count for the next one.
		try := int64(rand.Int32()) //nolint:gosec // it only tells answers apart
		s.c.mu.Lock()
		message := e.seal(&s.c.cfg, try, pdu)
		s.c.mu.Unlock()
		rows, err := exchange(s, message, func(in []byte) ([]Row, error) { return s.readV3(e, in, try, id) })
		if errors.Is(err, ErrNoAnswer) && !s.known(e) {
			return nil, fmt.Errorf("%w. It told its id before, so check the second password and its method: some devices say nothing when they can't decrypt a request", err)
		}
		if !errors.Is(err, errOutOfStep) {
			return rows, err
		}
		if again {
			return nil, errors.New("the clock of the device's SNMP part does not run evenly, so it refuses every request")
		}
	}
}

// known reports whether the device has ever sent a signed answer.
func (s *Session) known(e *engine) bool {
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	return e.confirmed
}

// errOutOfStep is a reason to ask once more. It never leaves this package.
var errOutOfStep = errors.New("the device has started again since the last request")

// engine returns what is known about the device, and asks it the first time.
func (s *Session) engine() (*engine, error) {
	s.c.mu.Lock()
	e := s.c.engine
	s.c.mu.Unlock()
	if e != nil {
		return e, nil
	}
	id := int64(rand.Int32()) //nolint:gosec // it only tells answers apart
	message, err := question(id)
	if err != nil {
		return nil, err
	}
	m, err := exchange(s, message, func(in []byte) (*sealed, error) {
		m, err := readV3(slices.Clone(in))
		if err == nil && m.id != id {
			err = errNotMine
		}
		return m, err
	})
	if err != nil {
		return nil, err
	}
	if len(m.engine) < 5 || len(m.engine) > 32 { // RFC 3411, section 5
		return nil, errMalformed
	}
	if e, err = newEngine(&s.c.cfg, m.engine, m.boots, m.time); err != nil {
		return nil, err
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	s.c.engine = e
	return e, nil
}

// readV3 reads the answer to the message try, which holds the request id.
func (s *Session) readV3(e *engine, in []byte, try, id int64) ([]Row, error) {
	m, err := readV3(in)
	if err != nil {
		return nil, err
	}
	if m.id != try {
		return nil, errNotMine
	}
	s.c.mu.Lock()
	defer s.c.mu.Unlock()
	if m.flags&flagAuth == 0 {
		return nil, s.refused(m)
	}
	old := e.verify(&s.c.cfg, m)
	if old != nil && !errors.Is(old, errOld) {
		return nil, old
	}
	data, err := e.open(m)
	if err == nil {
		data, err = inner(data)
	}
	if err != nil {
		return nil, err
	}
	a, err := readPDU(data)
	if err == nil && reported(a) == reportTime {
		if old != nil { // a reset device starts to count again. Nobody can have this from before, because of the id
			s.c.engine = nil
		}
		return nil, errOutOfStep // otherwise verify has noted the device's time
	}
	if old != nil {
		return nil, old
	}
	if m.flags&flagPriv == 0 {
		return nil, errForged // only the message above comes without encryption
	}
	return finish(a, err, id)
}

// refused reads a message without a signature. It only says what is wrong, or that the device has to
// be asked for its id again.
func (s *Session) refused(m *sealed) error {
	data, err := m.data.within(tagSequence)
	if err == nil {
		data, err = inner(data)
	}
	if err != nil {
		return errMalformed
	}
	a, err := readPDU(data)
	if err != nil {
		return errMalformed
	}
	switch reported(a) {
	case reportLevel:
		return errors.New("the device does not allow this user with sign-in and encryption")
	case reportUser:
		return errors.New("the device does not know this user")
	case reportSum:
		return errors.New("the device refuses the sign-in: check the first password and its method")
	case reportDecryption:
		return errors.New("the device can't decrypt the request: check the second password and its method")
	case reportEngine, reportTime: // the device was replaced or set up again
		s.c.engine = nil
		return errOutOfStep
	}
	return errForged
}
