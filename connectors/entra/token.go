// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// signedFor is how long somebody can sign in with a signed text.
const signedFor = 5 * time.Minute

// assertion is the text that proves to Microsoft that the relay has the key. Each one is good for one sign-in. There is
// none with a certificate that Microsoft can't take.
func (c *Client) assertion(now time.Time) (string, error) {
	const minutes = "2006-01-02 15:04 UTC"
	from, to, clock := c.certificate.NotBefore, c.certificate.NotAfter, "the clock of this computer shows "+now.UTC().Format(minutes)
	if now.Before(from) {
		return "", fmt.Errorf("the certificate of the relay is not valid before %s, and %s. If the clock is wrong, set it", from.UTC().Format(minutes), clock)
	}
	if now.After(to) {
		return "", fmt.Errorf("the certificate of the relay expired on %s, and %s. If the clock is wrong, set it. If not, the relay needs a new certificate, and the app in Microsoft's portal too", to.UTC().Format(minutes), clock)
	}
	var id [16]byte
	_, _ = rand.Read(id[:]) // it never fails
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	mark := sha256.Sum256(c.certificate.Raw)                                                                                              // by this, Microsoft finds the certificate among those of the app
	header, _ := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(mark[:])}) // texts and numbers always work
	claims, _ := json.Marshal(map[string]any{
		"aud": "https://" + signInHost + c.signInPath(), "iss": c.app, "sub": c.app,
		"jti": fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		"nbf": now.Unix(), "iat": now.Unix(), "exp": now.Add(signedFor).Unix(),
	})
	text := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(text))
	signature, err := c.key.Sign(rand.Reader, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		return "", errors.New("the relay can't sign with its key") // the error can say something about the key
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
