// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package config reads the relay's config file. The file names devices and
// where their credentials are; it never holds a credential itself.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/besfort-ai/relay/internal/secrets"
)

// Config is the relay's config file.
type Config struct {
	// AuditFile is the local audit log. Default: next to the config file.
	AuditFile string `json:"audit_file,omitempty"`
	// MaxResultKB caps one tool result. Default 256.
	MaxResultKB int `json:"max_result_kb,omitempty"`
	// CallsPerMinute limits tool calls from the AI client. Default 60.
	CallsPerMinute int `json:"calls_per_minute,omitempty"`
	// FortiGate lists the FortiGates the relay may read.
	FortiGate []FortiGate `json:"fortigate"`
}

// FortiGate is one device entry.
type FortiGate struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	VDOM string `json:"vdom,omitempty"`
	// Credential is a reference such as keychain:fortigate-fw1 (see package secrets).
	Credential string `json:"credential"`
	// PinSHA256 is the SHA-256 fingerprint of the device certificate.
	PinSHA256 string `json:"pin_sha256,omitempty"`
	// CAFile is a PEM file with the CA that signed the device certificate.
	CAFile string `json:"ca_file,omitempty"`
	// TimeoutSeconds per request. Default 20.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// Timeout returns the request timeout.
func (f FortiGate) Timeout() time.Duration {
	if f.TimeoutSeconds <= 0 {
		return 20 * time.Second
	}
	return time.Duration(f.TimeoutSeconds) * time.Second
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// DefaultPath is where the relay looks for its config when none is given.
func DefaultPath() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Besfort", "relay", "config.json")
	}
	if runtime.GOOS == "linux" && os.Getuid() == 0 {
		return "/etc/besfort/relay/config.json"
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "besfort", "relay", "config.json")
}

// Load reads and checks a config file. Unknown fields are an error, so a
// mistyped option or a pasted token is caught.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if c.AuditFile == "" {
		c.AuditFile = filepath.Join(filepath.Dir(path), "audit.jsonl")
	} else if !filepath.IsAbs(c.AuditFile) {
		c.AuditFile = filepath.Join(filepath.Dir(path), c.AuditFile)
	}
	for i := range c.FortiGate {
		if c.FortiGate[i].CAFile != "" && !filepath.IsAbs(c.FortiGate[i].CAFile) {
			c.FortiGate[i].CAFile = filepath.Join(filepath.Dir(path), c.FortiGate[i].CAFile)
		}
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return &c, nil
}

// Validate checks the values.
func (c *Config) Validate() error {
	var errs []error
	if c.MaxResultKB < 0 || c.MaxResultKB > 4096 {
		errs = append(errs, errors.New("max_result_kb must be between 1 and 4096"))
	}
	if c.CallsPerMinute < 0 || c.CallsPerMinute > 600 {
		errs = append(errs, errors.New("calls_per_minute must be between 1 and 600"))
	}
	seen := map[string]bool{}
	for i, f := range c.FortiGate {
		where := fmt.Sprintf("fortigate[%d]", i)
		if !nameRE.MatchString(f.Name) {
			errs = append(errs, fmt.Errorf("%s: name must be lowercase letters, digits, dash or underscore", where))
		}
		if seen[f.Name] {
			errs = append(errs, fmt.Errorf("%s: name %q used twice", where, f.Name))
		}
		seen[f.Name] = true
		if f.URL == "" {
			errs = append(errs, fmt.Errorf("%s: url is missing", where))
		}
		if f.Credential == "" {
			errs = append(errs, fmt.Errorf("%s: credential is missing", where))
		}
		if err := secrets.ForDevice(f.Credential); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if f.PinSHA256 != "" && f.CAFile != "" {
			errs = append(errs, fmt.Errorf("%s: set pin_sha256 or ca_file, not both", where))
		}
	}
	return errors.Join(errs...)
}

// MaxResultBytes returns the result cap in bytes.
func (c *Config) MaxResultBytes() int {
	if c.MaxResultKB <= 0 {
		return 256 << 10
	}
	return c.MaxResultKB << 10
}

// Rate returns the allowed calls per minute.
func (c *Config) Rate() int {
	if c.CallsPerMinute <= 0 {
		return 60
	}
	return c.CallsPerMinute
}
