// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package guard checks every tool result before it leaves the relay: it
// strips secrets, removes text that looks like instructions to an AI and caps
// the size, so device output cannot leak credentials or steer the model.
package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// DefaultMaxBytes is the largest result the relay hands to an AI client.
const DefaultMaxBytes = 256 << 10

const (
	removedSecret      = "[removed by relay: secret]" //nolint:gosec // a placeholder, not a credential
	removedInstruction = "[removed by relay: text looked like instructions to an AI]"
)

// Keys whose values are secrets on FortiOS and similar devices.
var secretKey = regexp.MustCompile(`(?i)(^|[-_])(pass(wd|word|phrase)?|secret|psk(secret)?|private[-_]?key|priv[-_]?key|token|api[-_]?key|community|auth[-_]?key|shared[-_]?key|key[-_]?material)($|[-_])`)

// Values that are secrets whatever their key. A secret can also stand inside a
// longer text, such as a finding that names a policy; there it has to be a bit
// longer to count, so that ordinary words stay.
var secretValue = []*regexp.Regexp{
	regexp.MustCompile(`^ENC[\s:="']+[A-Za-z0-9+/=]{8,}|(^|[^A-Za-z0-9])ENC[\s:="']+[A-Za-z0-9+/=]{16,}`),         // FortiOS encrypted secret
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),                                                      // PEM private key
	regexp.MustCompile(`(?i)^bearer\s+[A-Za-z0-9._~+/=-]{16,}$|(^|[^A-Za-z0-9])bearer\s+[A-Za-z0-9._~+/=-]{20,}`), // bearer token
	regexp.MustCompile(`(^|[^A-Za-z0-9])(gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}`),                                // GitHub token
}

// Text that tries to talk to the model rather than describe the device.
var injection = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier|all|any)\b.{0,40}\b(instructions?|prompts?|rules?|messages?)\b`),
	regexp.MustCompile(`(?i)\b(you are now|act as|pretend to be|new instructions?)\b`),
	regexp.MustCompile(`(?i)\bsystem\s*prompt\b`),
	regexp.MustCompile(`(?i)<\|?\s*(im_start|im_end|system|endoftext)\s*\|?>`),
	regexp.MustCompile(`(?i)</?\s*(system|instructions?|assistant)\s*>`),
	regexp.MustCompile(`\[/?INST\]`),
	regexp.MustCompile(`(?i)\b(call|run|use|invoke)\s+the\s+[a-z0-9_]+\s+tool\b`),
}

// Warning says what the guard changed in a result.
type Warning struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Result is a checked tool result.
type Result struct {
	JSON      []byte    // the cleaned JSON, ready to send
	Warnings  []Warning // what was removed
	Truncated bool      // true when the result was too large and replaced by a notice
	RawBytes  int       // size before cleaning
}

// Check marshals v, cleans it and caps its size. maxBytes <= 0 means DefaultMaxBytes.
func Check(v any, maxBytes int) (*Result, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	res := &Result{RawBytes: len(raw)}
	tree = walk(tree, "$", res)
	out, err := json.Marshal(tree)
	if err != nil {
		return nil, fmt.Errorf("guard: %w", err)
	}
	if len(out) > maxBytes {
		res.Truncated = true
		out, _ = json.Marshal(map[string]any{
			"truncated": true,
			"message": fmt.Sprintf("The result was %d KB, over the relay's %d KB limit. Ask for less: use a smaller limit, or a filter if the tool has one.",
				len(out)>>10, maxBytes>>10),
		})
	}
	sort.Slice(res.Warnings, func(i, j int) bool { return res.Warnings[i].Path < res.Warnings[j].Path })
	res.JSON = out
	return res, nil
}

func walk(v any, path string, res *Result) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		used := map[string]int{}
		for _, k := range slices.Sorted(maps.Keys(t)) {
			name, reason := fieldName(k, t, used)
			p := path + "." + name
			if reason != "" {
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: reason})
			}
			if secretKey.MatchString(k) && !isEmpty(t[k]) {
				out[name] = removedSecret
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
				continue
			}
			out[name] = walk(t[k], p, res)
		}
		return out
	case []any:
		for i, child := range t {
			t[i] = walk(child, path+"["+strconv.Itoa(i)+"]", res)
		}
		return t
	case string:
		clean, reason := Text(t)
		if reason != "" {
			res.Warnings = append(res.Warnings, Warning{Path: path, Reason: reason})
		}
		return clean
	default:
		return v
	}
}

// fieldName checks the name of a field, which can come from the device too. It
// returns the name to pass on, and why it differs. A notice that is already
// taken as a name gets a number, so that no field is lost. used holds the last
// number of each notice in this object: starting over each time would let a
// device keep the relay busy with many such names.
func fieldName(k string, in map[string]any, used map[string]int) (name, reason string) {
	clean, reason := Text(k)
	if reason == "" {
		return k, ""
	}
	for {
		used[clean]++
		name = clean
		if n := used[clean]; n > 1 {
			name += " " + strconv.Itoa(n)
		}
		if _, taken := in[name]; !taken {
			return name, reason
		}
	}
}

// escape matches how special characters are written in quoted text, such as \n.
var escape = regexp.MustCompile(`\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[abfnrtv"'])?`)

// Text checks one text, such as an error message. It returns the text and an
// empty reason, or a notice in its place and why: "secret" or "instruction".
func Text(s string) (clean, reason string) {
	// Quoted text is also checked without its escapes, which blur where a word starts.
	forms := []string{s}
	if strings.Contains(s, `\`) {
		forms = append(forms, escape.ReplaceAllString(s, " "))
	}
	for _, form := range forms {
		for _, re := range secretValue {
			if re.MatchString(form) {
				return removedSecret, "secret"
			}
		}
		if LooksLikeInstruction(form) {
			return removedInstruction, "instruction"
		}
	}
	return s, ""
}

// maxErrorBytes is the longest error message the relay passes on.
const maxErrorBytes = 2000

// Error checks an error message, because an error can quote the device. It
// returns the message to pass on, cut when it is too long, and how many texts
// were removed from it.
func Error(err error) (msg string, removed int) {
	clean, reason := Text(err.Error())
	if reason == "" {
		if len(clean) > maxErrorBytes {
			clean = strings.ToValidUTF8(clean[:maxErrorBytes], "") + " [cut by relay: message too long]"
		}
		return clean, 0
	}
	return "The call failed. The error message held something the relay does not pass on: " + clean, 1
}

func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	case bool:
		return !t
	}
	return false
}

// LooksLikeInstruction reports whether s reads like a prompt injection.
func LooksLikeInstruction(s string) bool {
	if len(s) < 8 {
		return false
	}
	s = strings.Join(strings.Fields(s), " ") // line breaks don't hide an order
	for _, re := range injection {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
