// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// People search docs/problems.md for the words on their screen. So what the first column quotes has to be
// what the relay says today, unless the row names an older version.
func TestProblemsPageQuotesTheRelay(t *testing.T) {
	var code strings.Builder
	err := filepath.WalkDir("../..", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		text, err := os.ReadFile(path)
		code.Write(text)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../docs/problems.md")
	if err != nil {
		t.Fatal(err)
	}
	// These come from the system, from Go, or are put together from parts.
	others := map[string]bool{
		"besfort: command not found": true, "The system cannot find ...": true, "config: open ...: no such file or directory": true,
		"certificate signed by unknown authority": true, "HTTP 401: token refused": true, "HTTP 403: permission denied": true, "HTTP 429": true,
	}
	quoted := regexp.MustCompile("`([^`]+)`")
	checked := 0
	for line := range strings.Lines(string(page)) {
		cells := strings.Split(line, " | ")
		if !strings.HasPrefix(line, "| ") || len(cells) < 3 {
			continue
		}
		now, _, _ := strings.Cut(cells[0], ", in v0.1.0")
		now, _, _ = strings.Cut(now, ". In v0.") // what an older version says instead
		if strings.HasSuffix(cells[0], ", in v0.1.0") {
			continue // the whole row is about the older version
		}
		for _, q := range quoted.FindAllStringSubmatch(now, -1) {
			if others[q[1]] || strings.HasPrefix(q[1], "--") || strings.HasSuffix(q[1], ":") {
				continue
			}
			checked++
			text := regexp.MustCompile(`^(credential in env|line 5): `).ReplaceAllString(q[1], "")
			for part := range strings.SplitSeq(text, "...") {
				if !strings.Contains(code.String(), strings.TrimSpace(part)) {
					t.Errorf("the relay never says %q", q[1])
				}
			}
		}
	}
	if checked < 25 {
		t.Errorf("only %d messages found on the page", checked)
	}
}
