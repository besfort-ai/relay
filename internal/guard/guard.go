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
	"regexp"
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

// Values that are secrets whatever their key.
var secretValue = []*regexp.Regexp{
	regexp.MustCompile(`^ENC [A-Za-z0-9+/=]{8,}`),                     // FortiOS encrypted secret
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),          // PEM private key
	regexp.MustCompile(`(?i)^bearer\s+[A-Za-z0-9._~+/=-]{16,}$`),      // bearer token
	regexp.MustCompile(`^(ghp|gho|ghs|github_pat)_[A-Za-z0-9_]{20,}`), // GitHub token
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
			"message": fmt.Sprintf("The result was %d KB, over the relay's %d KB limit. Ask for less: use offset and limit, or a filter such as policy_id.",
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
		for k, child := range t {
			p := path + "." + k
			if secretKey.MatchString(k) && !isEmpty(child) {
				t[k] = removedSecret
				res.Warnings = append(res.Warnings, Warning{Path: p, Reason: "secret"})
				continue
			}
			t[k] = walk(child, p, res)
		}
		return t
	case []any:
		for i, child := range t {
			t[i] = walk(child, path+"["+strconv.Itoa(i)+"]", res)
		}
		return t
	case string:
		for _, re := range secretValue {
			if re.MatchString(t) {
				res.Warnings = append(res.Warnings, Warning{Path: path, Reason: "secret"})
				return removedSecret
			}
		}
		if LooksLikeInstruction(t) {
			res.Warnings = append(res.Warnings, Warning{Path: path, Reason: "instruction"})
			return removedInstruction
		}
		return t
	default:
		return v
	}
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
	for _, re := range injection {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
