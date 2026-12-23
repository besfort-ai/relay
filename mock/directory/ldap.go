// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package directory

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Serve speaks LDAP on l and asks h for the answers. A sign-in becomes GET /bind and a search
// GET /search, both with the name and password of the connection. Everything else, such as a
// change, becomes a POST with the name of the operation. h answers with JSON (see Server).
// It returns when l is closed, and closes all connections.
func Serve(l net.Listener, h http.Handler) {
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	for {
		conn, err := l.Accept()
		mu.Lock()
		if err != nil {
			for c := range open {
				_ = c.Close()
			}
			mu.Unlock()
			return
		}
		open[conn] = true
		mu.Unlock()
		go func() {
			s := &session{Conn: conn, handler: h}
			s.run()
			_ = conn.Close()
			mu.Lock()
			delete(open, conn)
			mu.Unlock()
		}()
	}
}

type session struct {
	net.Conn
	handler        http.Handler
	user, password string
}

var operations = map[ber.Tag]string{
	ldap.ApplicationModifyRequest: "modify", ldap.ApplicationAddRequest: "add", ldap.ApplicationDelRequest: "delete",
	ldap.ApplicationModifyDNRequest: "rename", ldap.ApplicationCompareRequest: "compare", ldap.ApplicationExtendedRequest: "extended",
}

func (s *session) run() {
	defer func() { _ = recover() }() // a handler that breaks off, or a message that is not LDAP
	in := bufio.NewReader(s)
	for {
		message, err := ber.ReadPacket(in)
		if err != nil {
			return
		}
		id, op := message.Children[0].Value.(int64), message.Children[1]
		switch op.Tag {
		case ldap.ApplicationUnbindRequest:
			return
		case ldap.ApplicationAbandonRequest:
		case ldap.ApplicationBindRequest:
			s.user, s.password = text(op.Children[1]), text(op.Children[2])
			s.answer(id, ldap.ApplicationBindResponse, http.MethodGet, "/bind")
		case ldap.ApplicationSearchRequest:
			filter, err := ldap.DecompileFilter(op.Children[6])
			if err != nil {
				return
			}
			q := url.Values{"base": {text(op.Children[0])}, "scope": {fmt.Sprint(op.Children[1].Value)}, "filter": {filter}, "seconds": {fmt.Sprint(op.Children[4].Value)}}
			for _, a := range op.Children[7].Children {
				q.Add("attribute", text(a))
			}
			if len(message.Children) > 2 {
				for _, c := range message.Children[2].Children {
					control, _ := ldap.DecodeControl(c)
					if page, ok := control.(*ldap.ControlPaging); ok {
						q.Set("size", fmt.Sprint(page.PagingSize))
						q.Set("cookie", string(page.Cookie))
					}
				}
			}
			s.answer(id, ldap.ApplicationSearchResultDone, http.MethodGet, "/search?"+q.Encode())
		default:
			s.answer(id, uint8(op.Tag)+1, http.MethodPost, "/"+operations[op.Tag])
		}
	}
}

func text(p *ber.Packet) string { return p.Data.String() }

// recorder collects an answer of the handler. Hijack gives the handler the connection itself.
type recorder struct {
	conn   net.Conn
	header http.Header
	code   int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) WriteHeader(code int)        { r.code = code }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) Flush()                      {}
func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return r.conn, bufio.NewReadWriter(bufio.NewReader(r.conn), bufio.NewWriter(r.conn)), nil
}

var resultCodes = map[int]uint16{
	http.StatusOK: ldap.LDAPResultSuccess, http.StatusUnauthorized: ldap.LDAPResultInvalidCredentials,
	http.StatusForbidden: ldap.LDAPResultInsufficientAccessRights, http.StatusNotFound: ldap.LDAPResultNoSuchObject,
	http.StatusMethodNotAllowed: ldap.LDAPResultUnwillingToPerform, http.StatusTooManyRequests: ldap.LDAPResultBusy,
	http.StatusServiceUnavailable: ldap.LDAPResultUnavailable, http.StatusBadGateway: ldap.LDAPResultSizeLimitExceeded,
}

func (s *session) answer(id int64, done uint8, method, address string) {
	r, err := http.NewRequest(method, address, http.NoBody)
	if err != nil {
		panic(err)
	}
	r.RequestURI = address
	r.SetBasicAuth(s.user, s.password)
	rec := &recorder{conn: s.Conn, header: http.Header{}, code: http.StatusOK}
	defer func() {
		if broken := recover(); broken != nil {
			_, _ = s.Write(append([]byte{0x30, 0x84, 0, 1, 0, 0}, rec.body.Bytes()...)) // says it is longer than it is
			panic(broken)
		}
	}()
	s.handler.ServeHTTP(rec, r)

	code, known := resultCodes[rec.code]
	if !known {
		code = ldap.LDAPResultOther
	}
	message := strings.Join(rec.header.Values("Set-Cookie"), " ")
	var a Answer
	if err := json.Unmarshal(rec.body.Bytes(), &a); rec.code != http.StatusOK || err != nil {
		message += " " + rec.body.String()
		if code == ldap.LDAPResultSuccess {
			code = ldap.LDAPResultOther
		}
	}
	var out []byte
	for _, e := range a.Entries {
		entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
		entry.AppendChild(octets(fmt.Sprint(e.DN)))
		list := sequence()
		for name, values := range e.Attributes {
			attribute := sequence()
			attribute.AppendChild(octets(name))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			all, ok := values.([]any)
			if !ok {
				all = []any{values}
			}
			for _, v := range all {
				value := fmt.Sprint(v)
				if raw, err := base64.StdEncoding.DecodeString(value); err == nil && name == "objectSid" {
					value = string(raw)
				}
				set.AppendChild(octets(value))
			}
			attribute.AppendChild(set)
			list.AppendChild(attribute)
		}
		entry.AppendChild(list)
		out = append(out, envelope(id, entry).Bytes()...)
	}
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(done), nil, "")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(code), ""))
	result.AppendChild(octets(""))
	result.AppendChild(octets(message))
	last := envelope(id, result)
	if r.URL.Query().Has("size") {
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
		page := ldap.NewControlPaging(0)
		page.SetCookie([]byte(fmt.Sprint(a.Cookie)))
		controls.AppendChild(page.Encode())
		last.AppendChild(controls)
	}
	_, _ = s.Write(append(out, last.Bytes()...))
}

func sequence() *ber.Packet {
	return ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
}

func octets(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
}

func envelope(id int64, op *ber.Packet) *ber.Packet {
	p := sequence()
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	p.AppendChild(op)
	return p
}
