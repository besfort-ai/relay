// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package activedirectory is the read-only Active Directory connector. It speaks LDAP over TLS
// with an ordinary account. A gate on the connection lets only sign-in, search and sign-out
// through, and only searches for attributes from a fixed list.
package activedirectory

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/relay/internal/devicetls"
)

var (
	// ErrIncomplete says that a part of the answer is missing, so none of it is used.
	ErrIncomplete = errors.New("the answer is not complete")
	// ErrNotReadOnly is returned when anything but a search for known attributes is tried.
	ErrNotReadOnly = errors.New("only searches for known attributes are allowed (read-only connector)")

	errTooLarge = fmt.Errorf("%w: it is larger than %d MB, the most the relay reads", ErrIncomplete, maxAnswerBytes>>20)
)

const (
	pageSize       = 1000 // the most a domain controller sends at once by default
	maxPages       = 5000
	maxAnswerBytes = 512 << 20 // for one tool call
	maxPacketBytes = 32 << 20
)

func init() { ber.MaxPacketLengthBytes = maxPacketBytes }

// readable are all attributes the relay ever asks for. Passwords, their hashes, recovery keys
// and the passwords of local administrators are not among them.
var readable = []string{
	"defaultNamingContext", "dnsHostName", "domainFunctionality",
	"name", "minPwdLength", "pwdHistoryLength", "pwdProperties", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
	"objectClass", "objectSid", "sAMAccountName", "displayName", "userPrincipalName", "description", "whenCreated",
	"userAccountControl", "msDS-User-Account-Control-Computed", "pwdLastSet", "lastLogonTimestamp", "lastLogon",
	"groupType", "member", "dNSHostName", "operatingSystem", "operatingSystemVersion",
}

// searchable are attributes that only stand in filters. A filter on a secret attribute would tell
// something about its value, so filters may name these and the readable ones only.
var searchable = []string{"cn", "distinguishedName", "memberOf", "objectCategory", "primaryGroupID", "sAMAccountType"}

// DeviceConfig says how to reach one domain controller.
type DeviceConfig struct {
	Name string
	// URL is ldaps://host[:port].
	URL string
	// User is the account to sign in with, such as besfort@example.lan.
	User     string
	Password string
	// CAFile and PinSHA256 say which certificate to trust, as for every device.
	CAFile, PinSHA256 string
	Timeout           time.Duration
}

// Client reads one domain.
type Client struct {
	cfg   DeviceConfig
	host  string
	tls   *tls.Config
	limit int // bytes the relay reads for one tool call
}

// NewClient checks the config. It does not connect.
func NewClient(cfg DeviceConfig) (*Client, error) {
	fail := func(what string) (*Client, error) {
		return nil, fmt.Errorf("active directory %s: %s", cfg.Name, what)
	}
	u, err := url.Parse(cfg.URL)
	switch {
	case cfg.Name == "":
		return nil, errors.New("active directory: a domain needs a name")
	case err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "":
		return fail("url must be just ldaps://host[:port]; LDAP without encryption is not possible")
	case cfg.User == "" || cfg.Password == "":
		return fail("user or password is missing") // a domain controller lets a sign-in without a password through as a guest
	}
	t, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("active directory %s: %w", cfg.Name, err)
	}
	t.ServerName = u.Hostname()
	port := u.Port()
	if port == "" {
		port = "636"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	return &Client{cfg: cfg, host: net.JoinHostPort(u.Hostname(), port), tls: t, limit: maxAnswerBytes}, nil
}

// Name is the domain's name in the relay.
func (c *Client) Name() string { return c.cfg.Name }

// gate is the connection to the domain controller. Everything the relay sends passes it.
type gate struct {
	net.Conn
	left int // bytes the relay still reads

	mu     sync.Mutex
	reason error // why the gate closed the connection
}

func (g *gate) Write(p []byte) (int, error) {
	if !allowed(p) {
		return 0, g.shut(ErrNotReadOnly)
	}
	return g.Conn.Write(p)
}

func (g *gate) Read(p []byte) (int, error) {
	n, err := g.Conn.Read(p)
	if g.left -= n; g.left < 0 {
		return 0, g.shut(errTooLarge)
	}
	return n, err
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

// allowed reports whether p is exactly one LDAP message that reads and nothing else.
func allowed(p []byte) bool {
	rest := bytes.NewReader(p)
	m, err := ber.ReadPacket(rest)
	if err != nil || rest.Len() > 0 || !is(m, ber.ClassUniversal, ber.TagSequence) || len(m.Children) < 2 ||
		!is(m.Children[0], ber.ClassUniversal, ber.TagInteger) || m.Children[1].ClassType != ber.ClassApplication {
		return false
	}
	op, more := m.Children[1], m.Children[2:]
	switch op.Tag {
	case ldap.ApplicationBindRequest, ldap.ApplicationUnbindRequest, ldap.ApplicationAbandonRequest:
		return len(more) == 0
	case ldap.ApplicationSearchRequest:
		if len(op.Children) != 8 || len(op.Children[7].Children) == 0 { // no list means all attributes
			return false
		}
		for _, a := range op.Children[7].Children {
			if name, _, _ := strings.Cut(a.Data.String(), ";range="); !listed(name, readable) {
				return false
			}
		}
		return allowedFilter(op.Children[6]) && (len(more) == 0 || len(more) == 1 && onlyPaging(more[0]))
	}
	return false
}

func is(p *ber.Packet, class ber.Class, tag ber.Tag) bool {
	return p.ClassType == class && p.Tag == tag
}

// allowedFilter looks at every attribute a filter names. Forms the relay never uses are refused.
func allowedFilter(f *ber.Packet) bool {
	if f.ClassType != ber.ClassContext {
		return false
	}
	name := f // the form "is there" holds just the name
	switch f.Tag {
	case ldap.FilterAnd, ldap.FilterOr, ldap.FilterNot:
		for _, part := range f.Children {
			if !allowedFilter(part) {
				return false
			}
		}
		return len(f.Children) > 0
	case ldap.FilterEqualityMatch, ldap.FilterSubstrings, ldap.FilterGreaterOrEqual, ldap.FilterLessOrEqual:
		if len(f.Children) != 2 {
			return false
		}
		name = f.Children[0]
	case ldap.FilterPresent:
	default:
		return false
	}
	return listed(name.Data.String(), readable) || listed(name.Data.String(), searchable)
}

// onlyPaging reports whether the message asks for pages and for nothing else.
func onlyPaging(controls *ber.Packet) bool {
	return is(controls, ber.ClassContext, 0) && len(controls.Children) == 1 && len(controls.Children[0].Children) > 0 &&
		controls.Children[0].Children[0].Data.String() == ldap.ControlTypePaging
}

func listed(name string, list []string) bool {
	return slices.ContainsFunc(list, func(l string) bool { return strings.EqualFold(l, name) })
}

// session is one signed-in connection. Every tool call has its own.
type session struct {
	c    *Client
	ctx  context.Context
	gate *gate
	ldap *ldap.Conn
	root *ldap.Entry
	base string // the domain, such as DC=example,DC=lan
}

// open connects and signs in. The caller calls close.
func (c *Client) open(ctx context.Context) (s *session, close func(), err error) {
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: c.tls}
	dialing, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	conn, err := dialer.DialContext(dialing, "tcp", c.host)
	if err != nil {
		return nil, nil, fmt.Errorf("active directory %s: %w", c.cfg.Name, devicetls.Error(err))
	}
	g := &gate{Conn: conn, left: c.limit}
	s = &session{c: c, ctx: ctx, gate: g, ldap: ldap.NewConn(g, true)}
	s.ldap.SetTimeout(c.cfg.Timeout)
	s.ldap.Start()
	stop := context.AfterFunc(ctx, func() { _ = g.Close() }) // ends a running search as well
	close = func() { stop(); _ = s.ldap.Close() }
	if err := s.ldap.Bind(c.cfg.User, c.cfg.Password); err != nil {
		close()
		return nil, nil, s.failed("sign in", err)
	}
	err = s.search("", ldap.ScopeBaseObject, "(objectClass=*)", []string{"defaultNamingContext", "dnsHostName", "domainFunctionality"},
		func(e *ldap.Entry) error { s.root = e; return nil })
	if err == nil && (s.root == nil || s.root.GetEqualFoldAttributeValue("defaultNamingContext") == "") {
		err = fmt.Errorf("active directory %s: %w: it does not say which domain it holds", c.cfg.Name, ErrIncomplete)
	}
	if err != nil {
		close()
		return nil, nil, err
	}
	s.base = s.root.GetEqualFoldAttributeValue("defaultNamingContext")
	return s, close, nil
}

// failed says what went wrong. The library's own errors can quote the server, so only the
// number of the error is used.
func (s *session) failed(what string, err error) error {
	reason := errors.New("the connection broke, or the answer was not LDAP")
	var code *ldap.Error
	switch {
	case s.ctx.Err() != nil:
		reason = s.ctx.Err()
	case s.gate.why() != nil:
		reason = s.gate.why()
	case errors.As(err, &code) && code.Err != nil && code.Err.Error() == "ldap: connection timed out": // the library has no name for it
		reason = errors.New("the domain controller did not answer in time")
	case errors.As(err, &code) && code.ResultCode == ldap.LDAPResultInvalidCredentials:
		reason = errors.New("the domain controller refuses the account; check its name and password, and whether it is locked or expired")
	case errors.As(err, &code) && code.ResultCode < ldap.ErrorNetwork:
		reason = fmt.Errorf("the domain controller answered with error %d (%s)", code.ResultCode, ldap.LDAPResultCodeMap[code.ResultCode])
		if code.ResultCode == ldap.LDAPResultSizeLimitExceeded || code.ResultCode == ldap.LDAPResultTimeLimitExceeded {
			reason = fmt.Errorf("%w: %w", ErrIncomplete, reason)
		}
	}
	return fmt.Errorf("active directory %s: %s: %w", s.c.cfg.Name, what, reason)
}

// search calls each for every object found, through all pages.
func (s *session) search(base string, scope int, filter string, attributes []string, each func(*ldap.Entry) error) error {
	limit := int(math.Ceil(s.c.cfg.Timeout.Seconds())) // 0 would mean no limit
	r := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, limit, false, filter, attributes, nil)
	page := ldap.NewControlPaging(pageSize)
	if scope != ldap.ScopeBaseObject {
		r.Controls = []ldap.Control{page}
	}
	for range maxPages {
		found, err := s.ldap.Search(r)
		if err != nil {
			return s.failed("search", err)
		}
		for _, e := range found.Entries {
			if err := each(e); err != nil {
				return fmt.Errorf("active directory %s: %w", s.c.cfg.Name, err)
			}
		}
		next, _ := ldap.FindControl(found.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if next == nil || len(next.Cookie) == 0 {
			return nil
		}
		page.SetCookie(next.Cookie)
	}
	return fmt.Errorf("active directory %s: %w: it has too many pages", s.c.cfg.Name, ErrIncomplete)
}
