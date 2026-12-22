// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net"
	"net/url"
	"strings"
)

const challengeSize = 32

// signed is what a relay signs. Every part comes with its length, so no two
// different sets of parts look the same.
func signed(address, relay string, challenge []byte) []byte {
	var b []byte
	for _, part := range []string{"besfort relay link 1", address, relay, string(challenge)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part))) //nolint:gosec // all parts are short
		b = append(b, part...)
	}
	return b
}

func sign(key ed25519.PrivateKey, address, relay string, challenge []byte) []byte {
	return ed25519.Sign(key, signed(address, relay, challenge))
}

func verify(key ed25519.PublicKey, address, relay string, challenge, signature []byte) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, signed(address, relay, challenge), signature)
}

// Address turns the address of a server into the one form both ends sign, such as
// "https://besfort.example.com". Plain http works only on the own computer.
func Address(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the server's address must look like https://besfort.example.com")
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	local := host == "localhost" || net.ParseIP(host).IsLoopback()
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return "", errors.New("the server's address must start with https://")
	}
	if port == "443" && u.Scheme == "https" || port == "80" && u.Scheme == "http" {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host, nil
}
