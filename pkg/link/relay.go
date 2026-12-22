// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
)

// Network says how a relay reaches the server.
type Network struct {
	// Proxy is the company proxy. Nil takes HTTPS_PROXY and NO_PROXY from the environment.
	Proxy *url.URL
	// RootCAs replaces the certificate authorities of the computer, for a company's own one.
	RootCAs *x509.CertPool
}

func (n Network) client() *http.Client {
	proxy := http.ProxyFromEnvironment
	if n.Proxy != nil {
		proxy = http.ProxyURL(n.Proxy)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               proxy,
			TLSClientConfig:     &tls.Config{RootCAs: n.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			DisableKeepAlives:   true,
		},
		// A redirect could lead the code or the relay to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type enrollment struct {
	Protocol  int    `json:"protocol"`
	Code      string `json:"code,omitempty"`
	PublicKey []byte `json:"public_key,omitempty"`
	Name      string `json:"name,omitempty"`
	Relay     string `json:"relay,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Enroll makes a new key and trades a one-time code for the id of this relay at
// the server. name is what people see on the server. Keep both results: the key is
// what the relay proves itself with from now on.
func Enroll(ctx context.Context, server string, network Network, code, name string) (relay string, key ed25519.PrivateKey, err error) {
	address, err := Address(server)
	if err != nil {
		return "", nil, err
	}
	if !named(name) {
		return "", nil, fmt.Errorf("a relay needs a name with at most %d characters", maxName)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	body, err := json.Marshal(enrollment{Protocol: Protocol, Code: code, PublicKey: public, Name: name})
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address+EnrollPath, bytes.NewReader(body))
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := network.client().Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("the server cannot be reached: %w", err)
	}
	defer res.Body.Close()
	var answer enrollment
	if err := json.NewDecoder(io.LimitReader(res.Body, firstBytes)).Decode(&answer); err != nil {
		return "", nil, fmt.Errorf("the server answered with status %d and not as a Besfort server does", res.StatusCode)
	}
	if answer.Reason != "" {
		return "", nil, errorOf(answer.Reason)
	}
	if res.StatusCode != http.StatusOK || !named(answer.Relay) {
		return "", nil, fmt.Errorf("the server answered with status %d and without an id for this relay", res.StatusCode)
	}
	return answer.Relay, key, nil
}

// Relay is the relay's end of the connection.
type Relay struct {
	Server  string
	Network Network
	ID      string
	Key     ed25519.PrivateKey
	Version string
	// Tools are what the relay offers. All must be [ReadOnly].
	Tools []Tool
	Log   *slog.Logger

	times times
}

// Connect keeps the relay connected until ctx ends. It returns earlier only when
// connecting again cannot help: the server does not know the relay (any more), it
// does not accept the relay's signature, or one of the two ends is too old.
func (r *Relay) Connect(ctx context.Context) error {
	address, err := Address(r.Server)
	if err != nil {
		return err
	}
	if err := checkTools(r.Tools); err != nil {
		return err
	}
	if len(r.Key) != ed25519.PrivateKeySize || !named(r.ID) || !named(r.Version) {
		return errors.New("link: a relay needs its id, key and version")
	}
	if hello, err := json.Marshal(r.hello()); err != nil || len(hello) > toServer {
		return errors.New("link: the list of tools is not valid or too large")
	}
	c := *r
	if c.times == (times{}) {
		c.times = normal
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	pause := c.times.pause
	for {
		start := time.Now()
		err := c.once(ctx, address)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, final := range []error{ErrUnknownRelay, ErrVersion, ErrSignature} {
			if errors.Is(err, final) {
				return final
			}
		}
		if time.Since(start) > c.times.stable {
			pause = c.times.pause
		}
		// A random part, so that many relays do not all come back in the same second.
		wait := pause/2 + mathrand.N(pause/2) //nolint:gosec // no secret
		c.Log.Warn("not connected to the server", "err", err, "next_try_in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		pause = min(2*pause, c.times.maxPause)
	}
}

func (r *Relay) hello() message {
	return message{Kind: kindHello, Version: r.Version, Tools: r.Tools}
}

// once connects and stays until the connection ends.
func (r *Relay) once(ctx context.Context, address string) error {
	first, cancel := context.WithTimeout(ctx, r.times.first)
	defer cancel()
	client := r.Network.client()
	ws, res, err := websocket.Dial(first, address+LinkPath, &websocket.DialOptions{HTTPClient: client})
	if res != nil && res.Body != nil {
		defer res.Body.Close()
	}
	if err != nil {
		return err
	}
	defer ws.CloseNow() //nolint:errcheck // the connection is over
	ws.SetReadLimit(toRelayBytes)
	w := wire{ws, r.times}

	m, err := w.receive(first, r.times.first)
	if err != nil {
		return err
	}
	if m.Kind != kindChallenge {
		return fmt.Errorf("%w: expected a challenge", ErrMessage)
	}
	// The version goes along even if the server speaks another one: the server's
	// answer then says so.
	if err := w.send(first, message{Kind: kindAuth, Protocol: Protocol, Relay: r.ID, Signature: sign(r.Key, address, r.ID, m.Challenge)}); err != nil {
		return err
	}
	if m, err = w.receive(first, r.times.first); err != nil {
		return err
	}
	if m.Kind == kindRefused {
		return errorOf(m.Reason)
	}
	if m.Kind != kindWelcome {
		return fmt.Errorf("%w: expected a welcome", ErrMessage)
	}
	if err := w.send(first, r.hello()); err != nil {
		return err
	}
	r.Log.Info("connected to the server", "server", address)
	ctx, end := context.WithCancel(ctx)
	defer end()
	go w.keepAlive(ctx)
	for {
		if _, err := w.receive(ctx, r.times.silence); err != nil {
			return err
		}
	}
}
