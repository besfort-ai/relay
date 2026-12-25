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
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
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
	FortiGate []FortiGate `json:"fortigate,omitempty"`
	// Switches lists the network switches the relay may read over SNMP.
	Switches []Switch `json:"switches,omitempty"`
	// ActiveDirectory lists the domains the relay may read.
	ActiveDirectory []ActiveDirectory `json:"active_directory,omitempty"`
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
func (f FortiGate) Timeout() time.Duration { return timeout(f.TimeoutSeconds) }

// ActiveDirectory is one domain entry.
type ActiveDirectory struct {
	Name string `json:"name"`
	// URL is ldaps://host[:port] of a domain controller.
	URL string `json:"url"`
	// User is the read-only account, such as besfort@example.lan. Its password is the credential.
	User string `json:"user"`
	// Credential, PinSHA256, CAFile and TimeoutSeconds are the same as for a FortiGate.
	Credential     string `json:"credential"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
	CAFile         string `json:"ca_file,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// Timeout returns the time to wait for one answer.
func (a ActiveDirectory) Timeout() time.Duration { return timeout(a.TimeoutSeconds) }

func timeout(seconds int) time.Duration {
	if seconds <= 0 {
		return 20 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

// Switch is one network switch. The three credentials are references such as keychain:sw1-auth.
type Switch struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host, or host:port when the port is not 161
	// For SNMPv3. Auth is sha224, sha256 (the default), sha384 or sha512. Priv is aes128 (the
	// default) or aes256.
	User           string `json:"user,omitempty"`
	Auth           string `json:"auth,omitempty"`
	AuthCredential string `json:"auth_credential,omitempty"`
	Priv           string `json:"priv,omitempty"`
	PrivCredential string `json:"priv_credential,omitempty"`
	// AllowUnencrypted has to be set for SNMPv2c, which protects nothing. The community then
	// takes the place of the user.
	AllowUnencrypted    bool   `json:"allow_unencrypted_snmp_v2c,omitempty"`
	CommunityCredential string `json:"community_credential,omitempty"`
	// TimeoutSeconds per request. Default 10.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// Timeout returns the request timeout.
func (s Switch) Timeout() time.Duration {
	if s.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}
	return time.Duration(s.TimeoutSeconds) * time.Second
}

func (s Switch) validate() error {
	var errs []error
	if s.Address == "" {
		errs = append(errs, errors.New("address is missing"))
	}
	if strings.Contains(s.Address, "/") {
		errs = append(errs, errors.New("address must be only the name or the IP address, such as 192.168.1.2, and the port when it is not 161"))
	}
	v3 := s.User != "" || s.AuthCredential != "" || s.PrivCredential != "" || s.Auth != "" || s.Priv != ""
	switch {
	case s.AllowUnencrypted && v3:
		errs = append(errs, errors.New("allow_unencrypted_snmp_v2c is for a switch without SNMPv3: remove it, or remove user, auth, auth_credential, priv and priv_credential"))
	case s.AllowUnencrypted && s.CommunityCredential == "":
		errs = append(errs, errors.New("community_credential is missing"))
	case s.AllowUnencrypted:
	case s.CommunityCredential != "":
		errs = append(errs, errors.New("a community is for SNMPv2c, which sends it and every answer unencrypted: use SNMPv3 with user, auth_credential and priv_credential, or set allow_unencrypted_snmp_v2c to true"))
	default:
		for _, f := range []struct{ name, value string }{{"user", s.User}, {"auth_credential", s.AuthCredential}, {"priv_credential", s.PrivCredential}} {
			if f.value == "" {
				errs = append(errs, fmt.Errorf("%s is missing", f.name))
			}
		}
	}
	return errors.Join(errs...)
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
	if err := once(b); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if c.AuditFile == "" {
		c.AuditFile = filepath.Join(filepath.Dir(path), "audit.jsonl")
	} else if !filepath.IsAbs(c.AuditFile) {
		c.AuditFile = filepath.Join(filepath.Dir(path), c.AuditFile)
	}
	var files []*string
	for i := range c.FortiGate {
		files = append(files, &c.FortiGate[i].CAFile)
	}
	for i := range c.ActiveDirectory {
		files = append(files, &c.ActiveDirectory[i].CAFile)
	}
	for _, f := range files {
		if *f != "" && !filepath.IsAbs(*f) {
			*f = filepath.Join(filepath.Dir(path), *f)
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

// once refuses a field that is there twice, and anything after the config. Go would take the
// second list of devices, fill its gaps from the first one, and not say a word about it.
func once(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var value func(where string) error
	value = func(where string) error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('['):
			for i := 0; dec.More(); i++ {
				if err := value(fmt.Sprintf("%s[%d]", where, i)); err != nil {
					return err
				}
			}
		case json.Delim('{'):
			var seen []string
			for dec.More() {
				t, err := dec.Token()
				if err != nil {
					return err
				}
				name, _ := t.(string)
				// Go takes "Switches" for "switches".
				if slices.ContainsFunc(seen, func(s string) bool { return strings.EqualFold(s, name) }) {
					return fmt.Errorf("%s is there twice: keep one, and put all its entries into it", strings.TrimPrefix(where+"."+name, "."))
				}
				seen = append(seen, name)
				if err := value(strings.TrimPrefix(where+"."+name, ".")); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = dec.Token() // the end of the list or of the object
		return err
	}
	if err := value(""); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is more text after the last bracket of the config: remove it, or put it inside")
	}
	return nil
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
	if c.Infisical != nil {
		errs = append(errs, c.Infisical.validate())
		if c.OpenBao != nil && c.OpenBao.Credential != "" && strings.EqualFold(c.OpenBao.Credential, c.Infisical.Credential) {
			errs = append(errs, errors.New("openbao and infisical have the same credential, so each would get the secret that opens the other: give each its own"))
		}
	}
	seen := map[string]bool{} // over all kinds of devices, because a call names only the device
	checkName := func(where, name string) {
		if !nameRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("%s: name must be lowercase letters, digits, dash or underscore", where))
		}
		if seen[name] {
			errs = append(errs, fmt.Errorf("%s: name %q used twice", where, name))
		}
		seen[name] = true
	}
	check := func(where, name, url, credential, pin, caFile string) { // what is reached over TLS
		checkName(where, name)
		if url == "" {
			errs = append(errs, fmt.Errorf("%s: url is missing", where))
		}
		if credential == "" {
			errs = append(errs, fmt.Errorf("%s: credential is missing", where))
		}
		if err := c.forDevice(credential); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if pin != "" && caFile != "" {
			errs = append(errs, fmt.Errorf("%s: set pin_sha256 or ca_file, not both", where))
		}
	}
	for i, f := range c.FortiGate {
		check(fmt.Sprintf("fortigate[%d]", i), f.Name, f.URL, f.Credential, f.PinSHA256, f.CAFile)
	}
	for i, s := range c.Switches {
		where := fmt.Sprintf("switches[%d]", i)
		checkName(where, s.Name)
		all := []error{s.validate()}
		for _, ref := range []string{s.AuthCredential, s.PrivCredential, s.CommunityCredential} {
			all = append(all, c.forDevice(ref))
		}
		if err := errors.Join(all...); err != nil { // Join leaves out what is nil
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	users := map[string]bool{}
	for i, a := range c.ActiveDirectory {
		where := fmt.Sprintf("active_directory[%d]", i)
		check(where, a.Name, a.URL, a.Credential, a.PinSHA256, a.CAFile)
		if a.User == "" {
			errs = append(errs, fmt.Errorf("%s: user is missing", where))
		}
		// The relay stops after a wrong password, but it counts for each entry.
		if user := strings.ToLower(a.User); user != "" && users[user] {
			errs = append(errs, fmt.Errorf("%s: the account %q is used twice; one entry for each domain is enough, and with two of them a wrong password could lock the account", where, a.User))
		} else {
			users[user] = true
		}
	}
	return errors.Join(errs...)
}

// forDevice refuses a credential that must not go to a device, or that nobody can find.
func (c *Config) forDevice(ref string) error {
	opens := map[string]string{} // the relay's own credential for each server with keys
	if c.OpenBao != nil {
		opens["OpenBao"] = c.OpenBao.Credential
	}
	if c.Infisical != nil {
		opens["Infisical"] = c.Infisical.Credential
	}
	for server, own := range opens {
		if ref != "" && strings.EqualFold(ref, own) {
			return fmt.Errorf("its credential is the one that opens %s, and the device would get it: name the device's own key, for example %s:fortigate-fw1", server, strings.ToLower(server))
		}
	}
	if server := onServer(ref); server != "" {
		if _, ok := opens[server]; !ok {
			return fmt.Errorf("the credential is in %s, but the config has no part %q that says where that is", server, strings.ToLower(server))
		}
	}
	return secrets.ForDevice(ref)
}

// Devices returns how many devices the config has.
func (c *Config) Devices() int { return len(c.FortiGate) + len(c.Switches) + len(c.ActiveDirectory) }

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
