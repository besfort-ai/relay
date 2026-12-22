// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package link connects a relay to a Besfort server. It holds both ends of the
// connection and the messages between them.
//
// The relay opens one outgoing connection, a WebSocket over HTTPS, so nobody has
// to open a port on the relay's network. It works through a company proxy and
// with a company's own certificate authority.
//
// # First contact
//
// An administrator gets a one-time code from the server. [Enroll] makes a new
// Ed25519 key on the relay, sends the public half together with the code, and
// gets the relay's id back. The private half never leaves the relay. A code that
// was used is worthless, also when the answer got lost on the way: get a new one.
//
// # Every connection
//
// The server sends a fresh random challenge. The relay signs it together with the
// server's address and its own id. So an old answer does not work again, and an
// answer for one server does not work at another. Then the relay says which
// version it is and which tools it has.
//
// # Tools
//
// Only tools that read can be offered. [Relay] refuses to start with any other
// tool, and the server refuses a relay that offers one.
//
// # When the connection ends
//
// Both ends notice within a little more than a minute, also when the network just
// goes silent. The relay connects again by itself, with growing pauses. It gives up
// only when that cannot help, and says why: the server does not know it any more, does
// not accept its signature, or one of the two ends is too old.
package link

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"
)

// Protocol is the version of the messages. Both ends must speak the same one.
const Protocol = 1

// The addresses on the server.
const (
	EnrollPath = "/relay/enroll"
	LinkPath   = "/relay/link"
)

// Limits of one connection.
const (
	MaxTools = 500 // tools of one relay

	firstBytes   = 4 << 10 // a message before the relay is known
	toRelayBytes = 4 << 10 // any message to a relay
	toServer     = 2 << 20 // any message to the server
	maxName      = 200     // characters of a name or an id
)

// Errors both ends use. A refused relay gets the reason in words as well.
var (
	ErrUnknownRelay = errors.New("this relay is not known to the server, or it was disconnected there: connect it with a new code")
	ErrBadCode      = errors.New("this code is wrong, was used already or has expired: get a new one")
	ErrVersion      = errors.New("the relay and the server do not speak the same version: update the older one of the two")
	ErrSignature    = errors.New("the server did not accept the proof of who this relay is: use the address from the server's own settings, or connect it with a new code")
	ErrDisconnected = errors.New("the relay is not connected")
	ErrTooLarge     = errors.New("the message is too large")
	ErrFailed       = errors.New("something went wrong at the other end: try again later")
	ErrMessage      = errors.New("not a valid message")
)

// Tool is what a relay tells the server about one of its tools.
type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Access      string          `json:"access"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

// ReadOnly is the only access a tool can have here.
const ReadOnly = "read"

// The kinds of messages. The server sends challenge, welcome and refused.
// The relay sends auth and hello. Both send ping.
const (
	kindChallenge = "challenge"
	kindAuth      = "auth"
	kindWelcome   = "welcome"
	kindRefused   = "refused"
	kindHello     = "hello"
	kindPing      = "ping"
)

// message is every message in one form. Which fields count depends on Kind.
type message struct {
	Kind      string   `json:"kind"`
	Protocol  int      `json:"protocol,omitempty"`
	Challenge []byte   `json:"challenge,omitempty"`
	Relay     string   `json:"relay,omitempty"`
	Signature []byte   `json:"signature,omitempty"`
	Version   string   `json:"version,omitempty"`
	Tools     toolList `json:"tools,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)

// toolList stops at the first tool too many. A list of empty tools takes far more memory
// than its text, so it must not be read to the end first.
type toolList []Tool

func (l *toolList) UnmarshalJSON(data []byte) error {
	*l = nil
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('[') {
		return errors.New("the tools are not a list")
	}
	for d.More() {
		if len(*l) == MaxTools {
			return fmt.Errorf("more than %d tools", MaxTools)
		}
		var t Tool
		if err := d.Decode(&t); err != nil {
			return err
		}
		*l = append(*l, t)
	}
	return nil
}

// parse reads one message and checks that everything its kind needs is there.
// A kind it does not know is no error, so that a later version can add one.
func parse(data []byte) (message, error) {
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		return message{}, fmt.Errorf("%w: %w", ErrMessage, err)
	}
	ok := true
	switch m.Kind {
	case "":
		ok = false
	case kindChallenge:
		ok = m.Protocol > 0 && len(m.Challenge) == challengeSize
	case kindAuth:
		ok = m.Protocol > 0
	case kindHello:
		if err := checkTools(m.Tools); err != nil {
			return message{}, err
		}
		ok = named(m.Version)
	}
	if !ok {
		return message{}, fmt.Errorf("%w: %q lacks something", ErrMessage, cut(m.Kind))
	}
	return m, nil
}

func named(s string) bool { return s != "" && utf8.RuneCountInString(s) <= maxName }

func cut(s string) string {
	if utf8.RuneCountInString(s) > maxName {
		return string([]rune(s)[:maxName])
	}
	return s
}

// checkTools makes sure that no tool can change anything.
func checkTools(tools []Tool) error {
	if len(tools) > MaxTools {
		return fmt.Errorf("%w: %d tools, at most %d", ErrMessage, len(tools), MaxTools)
	}
	seen := map[string]bool{}
	for _, t := range tools {
		if !toolName.MatchString(t.Name) || seen[t.Name] {
			return fmt.Errorf("%w: tool name %q is not valid or there twice", ErrMessage, cut(t.Name))
		}
		seen[t.Name] = true
		if t.Access != ReadOnly {
			return fmt.Errorf("%w: tool %q does not only read, so it is refused", ErrMessage, t.Name)
		}
	}
	return nil
}

// reasons are the errors that travel by name.
var reasons = map[string]error{
	"unknown_relay": ErrUnknownRelay, "version": ErrVersion, "signature": ErrSignature, "bad_code": ErrBadCode, "failed": ErrFailed,
}

func reasonOf(err error) string {
	for name, e := range reasons {
		if errors.Is(err, e) {
			return name
		}
	}
	return "failed"
}

func errorOf(reason string) error {
	if err, ok := reasons[reason]; ok {
		return err
	}
	return ErrFailed
}
