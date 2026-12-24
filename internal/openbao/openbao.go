// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package openbao reads the keys of devices from the customer's own OpenBao. The relay asks when it
// starts and keeps a key in memory only. It changes nothing there.
package openbao

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/relay/internal/config"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/secrets"
)

// timeout is for one question and its answer. Tests use a shorter one.
var timeout = 10 * time.Second

const (
	maxAnswer = 1 << 20
	field     = "token" // of a secret, holds the key of the device
)

// store reads secrets of version 2 of the key/value engine.
type store struct {
	cfg  config.OpenBao
	own  *secrets.Resolver // where the relay's own way into OpenBao is kept
	http *http.Client

	mu    sync.Mutex
	token string // of this start, after the first question
}

// Add lets res find what begins with "openbao:", if the config names an OpenBao.
func Add(res *secrets.Resolver, cfg *config.Config) (*secrets.Resolver, error) {
	if cfg.OpenBao == nil {
		return res, nil
	}
	c := *cfg.OpenBao
	t, err := devicetls.Config(c.PinSHA256, c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("openbao: %w", err)
	}
	return res.With("openbao", &store{cfg: c, own: res, http: &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil, // like a device, it is in the customer's own network
			DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
			TLSClientConfig:     t,
			TLSHandshakeTimeout: timeout,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     timeout,
		},
		// A redirect could carry the token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}), nil
}

// What the relay says never quotes OpenBao, because an answer can hold a secret.
var (
	errRefused  = errors.New("it refused the relay: the relay's own token there is old or wrong, or its policy does not allow to read this secret. Look at namespace, mount and folder in the config too")
	errLogin    = errors.New("it refused role_id with the secret id of the relay: one of them is wrong, or the secret id is used up or too old, or namespace is missing in the config. Stop the relay until that is corrected, because OpenBao locks a role after a few wrong tries")
	errLocked   = errors.New("it does not let this role in, for one of two reasons. After a few wrong secret ids the role is locked: stop the relay, correct the secret id, and wait 15 minutes or unlock the role. Or AppRole is not on at auth/approle there: look at that, and at namespace in the config")
	errNoLogin  = errors.New("it has no way to sign in there: look at namespace in the config")
	errBusy     = errors.New("it has a problem or is too busy: try again later, and look at its own log if that stays so")
	errSealed   = errors.New("it is sealed or not ready: somebody has to unseal it")
	errRedirect = errors.New("it sends the relay to another address: put the address of the active server into url. If it is there already, the active server is away or has changed")
	errAnswer   = errors.New("the answer is not from OpenBao: check url in the part \"openbao\" of the config")
	errField    = fmt.Errorf("the secret is there, but has no text in the field %q", field)
	errTooLarge = errors.New("the answer is larger than the relay reads")
)

// named is [devicetls.Error] with the name of who is meant.
func named(err error) error {
	err = devicetls.Error(err)
	return unreachable{strings.ReplaceAll(err.Error(), "the device", "OpenBao"), err}
}

type unreachable struct {
	text string
	error
}

func (e unreachable) Error() string { return e.text }
func (e unreachable) Unwrap() error { return e.error }

// Get returns the field "token" of the secret.
func (s *store) Get(ctx context.Context, key string) (string, error) {
	token, err := s.signIn(ctx)
	if err != nil {
		return "", err
	}
	var got struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	switch status, err := s.ask(ctx, http.MethodGet, path.Join(s.cfg.MountOrDefault(), "data", s.cfg.Folder, key), token, nil, &got); {
	case err != nil:
		return "", err
	case status == http.StatusNotFound:
		return "", fmt.Errorf("%w: look at namespace, mount and folder in the config too, and whether the engine is version 2", secrets.ErrNotFound)
	case status == http.StatusForbidden:
		return "", errRefused
	case status != http.StatusOK:
		return "", errAnswer
	}
	var value string
	if err := json.Unmarshal(got.Data.Data[field], &value); err != nil || value == "" {
		return "", errField
	}
	return value, nil
}

// signIn returns the token for the questions of this start.
func (s *store) signIn(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token != "" {
		return s.token, nil
	}
	own, err := s.own.Resolve(ctx, s.cfg.Credential)
	if err != nil {
		return "", fmt.Errorf("the relay's own %w", err)
	}
	if s.cfg.RoleID == "" {
		s.token = own
		return own, nil
	}
	var got struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	status, err := s.ask(ctx, http.MethodPost, "auth/approle/login", "", map[string]string{"role_id": s.cfg.RoleID, "secret_id": own}, &got)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusBadRequest:
		return "", errLogin
	case status == http.StatusForbidden:
		return "", errLocked
	case status == http.StatusNotFound:
		return "", errNoLogin
	case status != http.StatusOK || got.Auth.Token == "":
		return "", errAnswer
	}
	s.token = got.Auth.Token
	return s.token, nil
}

// ask sends one question. It reads the answer into out only when the status is 200.
func (s *store) ask(ctx context.Context, method, where, token string, body, out any) (status int, err error) {
	u, err := url.Parse(s.cfg.URL)
	if err != nil {
		return 0, errAnswer // config.Validate has looked at it before
	}
	var send io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		send = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/v1/" + where}).String(), send)
	if err != nil {
		return 0, errAnswer
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if s.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", s.cfg.Namespace)
	}
	res, err := s.http.Do(req)
	if err != nil {
		return 0, named(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	switch {
	case err != nil:
		return 0, named(err)
	case len(b) > maxAnswer:
		return 0, errTooLarge
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return 0, errRedirect
	case res.StatusCode == http.StatusServiceUnavailable:
		return 0, errSealed
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return 0, errBusy
	case res.StatusCode != http.StatusOK:
		return res.StatusCode, nil
	}
	if json.Unmarshal(b, out) != nil {
		return 0, errAnswer
	}
	return res.StatusCode, nil
}
