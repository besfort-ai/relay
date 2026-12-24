// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package config reads the relay's config file. The file names devices and
// where their credentials are; it never holds a credential itself.
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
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
	// OpenBao is where credentials that begin with openbao: are kept. Nil means nowhere.
	OpenBao *OpenBao `json:"openbao,omitempty"`
	// FortiGate lists the FortiGates the relay may read.
	FortiGate []FortiGate `json:"fortigate"`
}

// OpenBao says how the relay reads keys from the customer's own OpenBao.
type OpenBao struct {
	URL string `json:"url"`
	// Mount is the path of the key/value engine, version 2. Default "secret".
	Mount string `json:"mount,omitempty"`
	// Folder is the part of the path between the mount and the name of a secret.
	Folder    string `json:"folder,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	// RoleID is the relay's role when it signs in with AppRole. Then Credential is where the secret id
	// is kept. Without a role it is where the relay's token for OpenBao is kept.
	RoleID     string `json:"role_id,omitempty"`
	Credential string `json:"credential"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
}

// MountOrDefault returns the path of the key/value engine.
func (o OpenBao) MountOrDefault() string { return cmp.Or(o.Mount, "secret") }

// pathRE is one or more names with a slash between them. None can be "." or "..".
var pathRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)

func (o OpenBao) validate() error {
	var errs []error
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		errs = append(errs, errors.New("openbao: url must be just https://host[:port]"))
	}
	for name, path := range map[string]string{"mount": o.Mount, "folder": o.Folder, "namespace": o.Namespace} {
		if path != "" && !pathRE.MatchString(path) {
			errs = append(errs, fmt.Errorf("openbao: %s may hold only letters, digits, dot, dash and underscore, with a slash between two names", name))
		}
	}
	switch {
	case o.Credential == "":
		errs = append(errs, errors.New("openbao: credential is missing: it says where the relay's own token or secret id for OpenBao is kept"))
	case inOpenBao(o.Credential):
		errs = append(errs, errors.New("openbao: the relay's own credential can't be in OpenBao itself: keep it on this computer"))
	default:
		if err := secrets.ForDevice(o.Credential); err != nil {
			errs = append(errs, fmt.Errorf("openbao: %w", err))
		}
	}
	if o.PinSHA256 != "" && o.CAFile != "" {
		errs = append(errs, errors.New("openbao: set pin_sha256 or ca_file, not both"))
	}
	return errors.Join(errs...)
}

func inOpenBao(credential string) bool { return strings.HasPrefix(credential, "openbao:") }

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
		return windowsPath()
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
	b, err := secrets.ReadFile(path)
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
	if c.OpenBao != nil && c.OpenBao.CAFile != "" && !filepath.IsAbs(c.OpenBao.CAFile) {
		c.OpenBao.CAFile = filepath.Join(filepath.Dir(path), c.OpenBao.CAFile)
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
	if c.OpenBao != nil {
		errs = append(errs, c.OpenBao.validate())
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
		if c.OpenBao != nil && f.Credential != "" && strings.EqualFold(f.Credential, c.OpenBao.Credential) {
			errs = append(errs, fmt.Errorf("%s: its credential is the one that opens OpenBao, and the FortiGate would get it: name the FortiGate's own key, for example openbao:fortigate-fw1", where))
		}
		if inOpenBao(f.Credential) && c.OpenBao == nil {
			errs = append(errs, fmt.Errorf("%s: the credential is in OpenBao, but the config has no part \"openbao\" that says where that is", where))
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
