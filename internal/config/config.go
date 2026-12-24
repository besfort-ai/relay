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
	// Infisical is the same for infisical:.
	Infisical *Infisical `json:"infisical,omitempty"`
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
var (
	pathRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	nameInPathRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

func (o OpenBao) validate() error {
	errs := []error{keyServer("openbao", "OpenBao", "token or secret id", o.URL, o.Credential, o.PinSHA256, o.CAFile)}
	for name, path := range map[string]string{"mount": o.Mount, "folder": o.Folder, "namespace": o.Namespace} {
		if path != "" && !pathRE.MatchString(path) {
			errs = append(errs, fmt.Errorf("openbao: %s may hold only letters, digits, dot, dash and underscore, with a slash between two names", name))
		}
	}
	return errors.Join(errs...)
}

// Infisical says how the relay reads keys from the customer's own Infisical.
type Infisical struct {
	URL       string `json:"url"`
	ProjectID string `json:"project_id"`
	// Environment is its short name, for example "prod".
	Environment string `json:"environment"`
	// Path is the folder of the secrets. Default "/".
	Path string `json:"path,omitempty"`
	// ClientID is the relay's machine identity, and Credential is where its client secret is kept.
	ClientID   string `json:"client_id"`
	Credential string `json:"credential"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
}

func (v Infisical) validate() error {
	errs := []error{keyServer("infisical", "Infisical", "client secret", v.URL, v.Credential, v.PinSHA256, v.CAFile)}
	for name, value := range map[string]string{"project_id": v.ProjectID, "environment": v.Environment, "client_id": v.ClientID} {
		if !nameInPathRE.MatchString(value) {
			errs = append(errs, fmt.Errorf("infisical: %s is missing, or holds something else than letters, digits, dot, dash and underscore", name))
		}
	}
	if path := strings.Trim(v.Path, "/"); path != "" && !pathRE.MatchString(path) {
		errs = append(errs, errors.New("infisical: path may hold only letters, digits, dot, dash and underscore, with a slash between two names"))
	}
	return errors.Join(errs...)
}

// keyServer checks what the parts for the servers with keys have in common.
func keyServer(part, name, own, address, credential, pin, caFile string) error {
	var errs []error
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		errs = append(errs, fmt.Errorf("%s: url must be just https://host[:port]", part))
	}
	switch {
	case credential == "":
		errs = append(errs, fmt.Errorf("%s: credential is missing: it says where the relay's own %s for %s is kept", part, own, name))
	case onServer(credential) != "":
		errs = append(errs, fmt.Errorf("%s: the relay's own credential can't be in %s itself: keep it on this computer", part, onServer(credential)))
	default:
		if err := secrets.ForDevice(credential); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", part, err))
		}
	}
	if pin != "" && caFile != "" {
		errs = append(errs, fmt.Errorf("%s: set pin_sha256 or ca_file, not both", part))
	}
	return errors.Join(errs...)
}

// onServer names the server a credential is on, or nothing when it is on this computer.
func onServer(credential string) string {
	switch place, _, _ := strings.Cut(credential, ":"); place {
	case "openbao":
		return "OpenBao"
	case "infisical":
		return "Infisical"
	}
	return ""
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
	if c.Infisical != nil && c.Infisical.CAFile != "" && !filepath.IsAbs(c.Infisical.CAFile) {
		c.Infisical.CAFile = filepath.Join(filepath.Dir(path), c.Infisical.CAFile)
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
	opens := map[string]string{} // the relay's own credential for each server with keys
	if c.OpenBao != nil {
		errs = append(errs, c.OpenBao.validate())
		opens["OpenBao"] = c.OpenBao.Credential
	}
	if c.Infisical != nil {
		errs = append(errs, c.Infisical.validate())
		opens["Infisical"] = c.Infisical.Credential
		if own := opens["OpenBao"]; own != "" && strings.EqualFold(own, c.Infisical.Credential) {
			errs = append(errs, errors.New("openbao and infisical have the same credential, so each would get the secret that opens the other: give each its own"))
		}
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
		for server, own := range opens {
			if f.Credential != "" && strings.EqualFold(f.Credential, own) {
				errs = append(errs, fmt.Errorf("%s: its credential is the one that opens %s, and the FortiGate would get it: name the FortiGate's own key, for example %s:fortigate-fw1", where, server, strings.ToLower(server)))
			}
		}
		if server := onServer(f.Credential); server != "" {
			if _, ok := opens[server]; !ok {
				errs = append(errs, fmt.Errorf("%s: the credential is in %s, but the config has no part %q that says where that is", where, server, strings.ToLower(server)))
			}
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
