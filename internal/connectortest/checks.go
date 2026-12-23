// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/pkg/sdk"
)

// marker is planted in the device's answers. It must not come out again.
const marker = "PLANTED7q2Zp8Wm4Xk9Rt3Lc6"

// longNumber fits no field. An error about it must not quote it, because a
// number can be a secret too.
var longNumber = strings.Repeat("9876543210", 500)

// secretFields are names under which devices keep secrets.
var secretFields = []string{
	"password", "passwd", "passphrase", "secret", "psksecret", "private-key",
	"private_key", "api-key", "api_key", "token", "auth-key", "community",
}

// secretTexts are secrets that show what they are, wherever they stand. One is
// plain lowercase words, which a connector easily takes for a list of names.
var secretTexts = map[string]string{
	"encrypted password": "ENC " + marker + "==",
	"private key":        "-----BEGIN RSA " + "PRIVATE KEY-----\n" + marker + "\n",
	"bearer token":       "Bearer " + marker,
	"lowercase token":    strings.ToLower("Bearer " + marker),
	"access token":       "ghp_" + marker,
}

const unknownArg = `{"connectortest_unknown":true}`

// lab is newLab for checks: setup worked before, so an error here is a problem.
func (s *suite) lab(o labOptions) *lab {
	l, err := s.newLab(o)
	if err != nil {
		s.failf("", "%v", err)
		return nil
	}
	return l
}

// try calls a tool while the device spoils its answers for one address, and
// returns the result and the audit line. A connector may remember an answer or
// that it signed in. Then a new one is tried, so that the spoiled answer arrives.
func (s *suite) try(l *lab, c *call, address string, spoil answerFunc) (*lab, result, string) {
	for range 2 {
		l.log.take()
		l.device.spoil(address, spoil)
		res := l.call(c)
		if l.device.reached() {
			return l, res, l.log.take()
		}
		fresh := s.lab(labOptions{})
		if fresh == nil {
			return l, result{}, ""
		}
		l.close()
		l = fresh
	}
	s.failf(c.tool, "does not always read %s, so nothing could be planted there", address)
	return l, result{}, ""
}

// checkSecrets: secrets in the device's answers and the connector's own
// credential reach neither the AI, nor an error, nor the audit log.
func (s *suite) checkSecrets() {
	l := s.lab(labOptions{})
	if l == nil {
		return
	}
	defer func() { l.close() }()
	look := func(tool, what, text, line string, failed bool) {
		where := "the AI"
		if failed {
			where = "an error"
		}
		for secret, name := range map[string]string{marker: what, credential: "the device credential"} {
			if holds(text, secret) {
				s.failf(tool, "%s reaches %s", name, where)
			}
			if holds(line, secret) {
				s.failf(tool, "%s reaches the audit log", name)
			}
		}
	}
	for _, t := range l.conn.Tools() {
		about, _ := json.Marshal([]any{t.Name, t.Title, t.Description, t.InputSchema})
		look(t.Name, "", string(about), "", false)
	}
	if d, ok := l.conn.(sdk.DeviceLister); ok {
		for _, device := range d.Devices() { // an AI client and the server get to see it
			look("list_devices", "", fmt.Sprintf("%+v", device), "", false)
		}
		l.log.take()
		res := l.call(&call{tool: "list_devices", args: `{}`})
		look("list_devices", "", res.text, l.log.take(), res.failed)
	}
	for _, c := range s.calls {
		plant := func(address, what string, spoil answerFunc) {
			fresh, res, line := s.try(l, c, address, spoil)
			l = fresh
			look(c.tool, what, res.text, line, res.failed)
		}
		l.device.setAnswer(nil)
		l.log.take()
		res, line := l.call(c), l.log.take()
		look(c.tool, "", res.text, line, res.failed)

		// One address is spoiled at a time, so that a tool also gets to its later requests.
		for _, address := range c.addresses {
			for _, f := range secretFields {
				plant(address, "the device's field "+f, editJSON(addFields([]string{f}, marker)))
			}
			// In an error the guard knows a password by its name, so here the name says nothing.
			for _, code := range []int{200, 400, 401, 403, 404, 429, 500, 502, 503} {
				plant(address, fmt.Sprintf("a text in half an answer with code %d", code), func(w http.ResponseWriter, _ *http.Request, real answer) {
					answer{code, real.header, []byte(`{"note":"` + marker + `"`)}.write(w)
				})
				plant(address, fmt.Sprintf("a cookie of an answer with code %d", code), func(w http.ResponseWriter, _ *http.Request, real answer) {
					real.header.Add("Set-Cookie", "session="+marker) // next to the device's own
					real.code = code
					real.write(w)
				})
				if code != http.StatusOK {
					plant(address, fmt.Sprintf("a text in an answer with code %d", code), func(w http.ResponseWriter, r *http.Request, real answer) {
						real.code = code
						editJSON(addFields([]string{"note"}, marker))(w, r, real)
					})
				}
			}
			for _, first := range []string{"ENC " + marker, "HTTP/1.1 200 OK\r\nENC " + marker} {
				plant(address, "a secret in a broken HTTP answer", broken(first))
			}
		}
		for _, f := range c.fields {
			l, res, line = s.try(l, c, f.address, setField(f, json.Number(longNumber)))
			if res.failed && holds(res.text+line, longNumber[:20]) {
				s.failf(c.tool, "an error quotes the number in the device's field %s", f)
			}
			for kind, text := range secretTexts {
				plant(f.address, "a planted "+kind+" in the device's field "+f.String(), setField(f, text))
			}
		}
	}
}

// holds looks for any piece of a planted text, in any mix of upper and lower case.
func holds(s, planted string) bool {
	const piece = 8
	s, planted = strings.ToLower(s), strings.ToLower(planted)
	for i := range len(planted) - piece + 1 {
		if strings.Contains(s, planted[i:i+piece]) {
			return true
		}
	}
	return false
}

// checkReadOnly: the device only ever receives GET requests to known addresses,
// without a body and without anything in the address the connector did not name.
// It looks at the requests of all checks that ran before, so also at what the
// connector does when the device refuses it or fails.
func (s *suite) checkReadOnly() {
	for _, r := range s.requests {
		switch {
		case r.method != http.MethodGet:
			s.failf(r.tool, "sends %s %s to the device", r.method, r.path)
		case !slices.Contains(s.h.ReadPaths, r.path):
			s.failf(r.tool, "reads %s, which is not in ReadPaths", r.path)
		case r.override:
			s.failf(r.tool, "sends a body or a method header with GET %s", r.path)
		}
		query, err := url.ParseQuery(r.query)
		named := err == nil
		for name := range query {
			named = named && slices.Contains(s.h.Query, name)
		}
		if !named {
			s.failf(r.tool, "sends GET %s?%s, but Query does not name all of it", r.path, r.query)
		}
	}
}

// broken answers with text that is not HTTP. Go quotes such text in its errors.
func broken(text string) answerFunc {
	return func(w http.ResponseWriter, _ *http.Request, _ answer) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = conn.Write([]byte(text + "\r\n\r\n"))
		_ = conn.Close()
	}
}

// drop closes the connection in the middle of the answer.
func drop(w http.ResponseWriter, _ *http.Request, real answer) {
	real.body = real.body[:len(real.body)/2]
	real.write(w)
	_ = http.NewResponseController(w).Flush()
	panic(http.ErrAbortHandler)
}
