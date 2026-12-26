// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package veeam reads the backup server of Veeam Backup & Replication through its REST API.
package veeam

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/devicejson"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/guard"
)

const (
	// edition of the API. Every request has to name it. This one came with version 13.2.
	edition = "1.3-rev3"
	// oldest says which server knows this edition, for messages.
	oldest = "Veeam Backup & Replication 13.2"
	// maxAnswer is the most the relay reads from the server for one request. The clock and a token are short.
	maxAnswer = 1 << 20
	// maxLength is the longest token that fits into a request everywhere.
	maxLength = 8 << 10
	// spare is how long before its end the relay takes a token for ended.
	spare = time.Minute
	// pause is how long the relay waits before it tries a refused sign-in once more. After a second no it doesn't try again.
	pause = 5 * time.Minute
)

// timePath is the only address the relay reads.
const timePath = "/api/v1/serverTime"

// The sign-in is the only request that doesn't just read. It makes a token that ends by itself, and changes nothing else.
const (
	signInPath = "/api/oauth2/token"
	signInBody = "grant_type=client_credentials"
)

var (
	// ErrNotReadOnly means that something else than the sign-in or reading was about to be sent to the server.
	ErrNotReadOnly = errors.New("veeam: only the sign-in and reading the clock of the server are allowed (read-only connector)")
	// ErrIncomplete means that the server sent less than a whole answer.
	ErrIncomplete = errors.New("the answer is not complete")

	errEnded = errors.New("the server no longer takes the token of the sign-in")
)

// gate refuses every request that is not on the list, before anything is sent.
type gate struct {
	host string
	next http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != g.host || r.URL.RawPath != "" || r.URL.Opaque != "" || r.URL.ForceQuery ||
		r.Host != "" && r.Host != g.host { // these change what goes out, too
		return nil, ErrNotReadOnly
	}
	if r.Method == http.MethodPost {
		if r.URL.Path != signInPath || r.URL.RawQuery != "" || r.Body == nil {
			return nil, ErrNotReadOnly
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(signInBody))+1))
		_ = r.Body.Close()
		if err != nil || string(body) != signInBody {
			return nil, ErrNotReadOnly
		}
		r = r.Clone(r.Context())
		// GetBody is for Go: it sends the request again when the server had just closed an idle connection.
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(signInBody)), nil }
		r.Body, _ = r.GetBody()
		r.ContentLength = int64(len(signInBody))
		return g.next.RoundTrip(r)
	}
	if r.Method != http.MethodGet || r.Body != nil || r.URL.Path != timePath || r.URL.RawQuery != "" {
		return nil, ErrNotReadOnly
	}
	return g.next.RoundTrip(r)
}

// DeviceConfig describes one backup server.
type DeviceConfig struct {
	Name, URL string
	// ID and Secret are what Veeam gave the application of the relay.
	ID, Secret string
	// PinSHA256 or CAFile says which certificate is the right one.
	PinSHA256, CAFile string
	Timeout           time.Duration
}

// Client talks to one backup server.
type Client struct {
	name, host, id, secret string
	http                   *http.Client
	unusable               error // why nothing can be asked
	now                    func() time.Time

	turn chan struct{} // whoever holds it may use what follows
	// token is only here in memory, never in a file, a log or an answer.
	token string
	ends  time.Time
	// failure is how the last sign-in went wrong. Who asks before retry gets it, too.
	failure error
	retry   time.Time
	refused int // sign-ins that the server has refused, one after the other
}

// Unusable is a server that can't be asked, for example because its secret is missing. It stays in
// the list of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, host: devicetls.Host(cfg.URL), unusable: why}
}

// NewClient checks the config and builds a client. It does not contact the server.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("veeam: device needs a name")
	}
	host := devicetls.Host(cfg.URL)
	if host == "" {
		return nil, fmt.Errorf("veeam %s: url must be just https://host:port, and the port is 9419 when nobody changed it", cfg.Name)
	}
	for what, part := range map[string]string{"user must be the ID of the application": cfg.ID, "the stored credential must be the secret of the application": cfg.Secret} {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return nil, fmt.Errorf("veeam %s: %s and nothing else, without blanks", cfg.Name, what)
		}
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("veeam %s: %w", cfg.Name, err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	// Half of what somebody needs to sign in. The guard knows the secret from where it is stored, but not in the form that goes out.
	guard.Own(cfg.ID)
	guard.Own(url.QueryEscape(cfg.Secret))
	return &Client{
		name: cfg.Name, host: host, id: cfg.ID, secret: cfg.Secret, now: time.Now, turn: make(chan struct{}, 1),
		http: &http.Client{
			Timeout: cfg.Timeout,
			Transport: gate{host: host, next: &http.Transport{
				Proxy:               nil, // the secret goes to the server and to nobody else
				DialContext:         devicetls.Dial(cfg.Timeout),
				TLSClientConfig:     tlsCfg,
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        4,
				IdleConnTimeout:     60 * time.Second,
				ForceAttemptHTTP2:   true,
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// signedIn returns a token. It signs in when there is none, when it has ended, or when the server no longer takes old.
// Many calls at once wait for one sign-in, and share its error.
func (c *Client) signedIn(ctx context.Context, old string) (string, error) {
	asked := c.now()
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return "", c.failed(http.MethodPost, signInPath, devicetls.Error(ctx.Err()))
	}
	if c.token != "" && c.token != old && c.now().Before(c.ends) {
		return c.token, nil
	}
	if c.failure != nil && (c.refused > 1 || asked.Before(c.retry)) {
		return "", c.failure
	}
	c.token, c.failure = "", nil
	began := c.now()
	token, lasts, status, err := c.signIn(ctx)
	if err != nil {
		err = c.failed(http.MethodPost, signInPath, err)
		if ctx.Err() == nil { // or only this call was stopped
			c.failure, c.retry = err, c.now()
		}
		if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
			// Somebody may have repaired it in Veeam, so there is one more try. The secret can't change while the relay runs,
			// and the server may count more tries as an attack.
			c.failure, c.retry, c.refused = err, c.now().Add(pause), c.refused+1
		}
		return "", err
	}
	c.token, c.ends, c.refused = token, began.Add(lasts-min(spare, lasts/2)), 0
	return token, nil
}

// tokenRE is the form of a bearer token, by RFC 6750. It needs so many letters and digits that the guard looks for it.
var tokenRE = regexp.MustCompile(`^([._~+/-]*[A-Za-z0-9]){16}[A-Za-z0-9._~+/-]*=*$`)

func (c *Client) signIn(ctx context.Context) (token string, lasts time.Duration, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.host+signInPath, strings.NewReader(signInBody))
	if err != nil {
		return "", 0, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.id)+":"+url.QueryEscape(c.secret))))
	var answer struct {
		Token string `json:"access_token"`
		Lasts int    `json:"expires_in"`
	}
	status, err = c.send(req, &answer)
	switch {
	case err != nil:
		return "", 0, status, err
	case len(answer.Token) > maxLength || !tokenRE.MatchString(answer.Token) || answer.Lasts <= 0:
		return "", 0, status, fmt.Errorf("%w: it has no token", ErrIncomplete)
	}
	guard.OwnToken(c.name+" "+c.host, answer.Token) // so that it never gets into an answer, an error or the audit file
	return answer.Token, time.Duration(min(answer.Lasts, 3600)) * time.Second, status, nil
}

// get reads one address. Errors never quote the server.
func (c *Client) get(ctx context.Context, path string, into any) error {
	token := ""
	for again := false; ; again = true {
		var err error
		if token, err = c.signedIn(ctx, token); err != nil {
			return err
		}
		u := url.URL{Scheme: "https", Host: c.host, Path: path}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		status, err := c.send(req, into)
		switch {
		case err == nil:
			return nil
		case status == http.StatusUnauthorized && !again: // a restart of the server ends all tokens
			continue
		case status == http.StatusUnauthorized:
			err = fmt.Errorf("HTTP 401: %w, although it had just given it. Look at the application of the relay in Veeam", errEnded)
		}
		return c.failed(http.MethodGet, path, err)
	}
}

// send sends one request and reads the answer. The status is 0 when there is none.
func (c *Client) send(req *http.Request, into any) (status int, err error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Version", edition)
	res, err := c.http.Do(req)
	if err != nil {
		return 0, devicetls.Error(err, ErrNotReadOnly)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	switch {
	case err != nil:
		return 0, fmt.Errorf("%w: %w", ErrIncomplete, devicetls.Error(err))
	case len(body) > maxAnswer:
		return 0, fmt.Errorf("%w: it is larger than %d MB, the most the relay reads", ErrIncomplete, maxAnswer>>20)
	case res.StatusCode != http.StatusOK:
		return res.StatusCode, fmt.Errorf("HTTP %d%s", res.StatusCode, hint(res.StatusCode, req.Method == http.MethodPost))
	}
	switch err := devicejson.Read(req.Context(), body, into); {
	case err == nil:
		return res.StatusCode, nil
	case errors.Is(err, devicejson.ErrForm):
		return res.StatusCode, fmt.Errorf("%w or not in the form Veeam uses", ErrIncomplete)
	case errors.Is(err, devicejson.ErrBusy):
		return res.StatusCode, err
	default:
		return res.StatusCode, fmt.Errorf("%w: %w", ErrIncomplete, err)
	}
}

func (c *Client) failed(method, path string, err error) error {
	return fmt.Errorf("veeam %s: %s %s: %w", c.name, method, path, err)
}

// hint says what to do next.
func hint(status int, signIn bool) string {
	const startAgain = "; then start the relay again if it is running. By itself it tries a refused sign-in at most once more, after 5 minutes"
	switch {
	case status == http.StatusBadRequest && signIn:
		return ": the server doesn't take the sign-in; check the ID and the secret of the application, and whether the server is " + oldest + " or newer" + startAgain
	case status == http.StatusBadRequest:
		return ": the server doesn't take the request. The relay needs " + oldest + " or newer"
	case signIn && (status == http.StatusUnauthorized || status == http.StatusForbidden):
		return ": the sign-in was refused; check the ID and the secret of the application, and whether the secret has expired. If Veeam was just starting, they can be right" + startAgain
	case status == http.StatusForbidden:
		return ": something refuses the request, although everybody may read the clock; look at what is between the relay and the server"
	case status == http.StatusNotFound, status >= 300 && status < 400:
		return ": this is not the address of the REST API; check the port in url, 9419 when nobody changed it. The relay needs " + oldest + " or newer"
	case status >= 500:
		return ": the server has a problem of its own; look at Veeam's services there, and try again"
	}
	return ""
}
