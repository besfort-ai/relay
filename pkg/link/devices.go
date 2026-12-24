// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxDevices is how many devices a relay can tell the server about.
const MaxDevices = 500

// MaxDeviceText is how many characters Problem and Note of a [Device] can have.
const MaxDeviceText = 500

// Device is what a relay tells the server about one device. It holds no credentials and
// nothing from the device's settings.
type Device struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // such as "FortiGate"
	Address string `json:"address,omitempty"`
	Version string `json:"version,omitempty"` // of its software, the last one the relay read
	// Reachable says whether it answered the last check, and Since when that began, as far
	// as the relay saw it.
	Reachable bool      `json:"reachable"`
	Since     time.Time `json:"since"`
	// Problem says why the relay could not read it, for a person who can fix it. It is empty
	// when Reachable is true, and from a relay that doesn't send it.
	Problem string `json:"problem,omitempty"`
	// Note is something to know about the device although it answers, such as a version of its
	// software that is not a tested one.
	Note string `json:"note,omitempty"`
}

type deviceList []Device

func (l *deviceList) UnmarshalJSON(data []byte) (err error) {
	*l, err = readList[Device](data, MaxDevices)
	return err
}

func (l deviceList) ok() bool {
	for _, d := range l {
		if !named(d.Name) || !named(d.Type) || utf8.RuneCountInString(d.Address) > maxName || utf8.RuneCountInString(d.Version) > maxName || d.Since.IsZero() ||
			utf8.RuneCountInString(d.Problem) > MaxDeviceText || utf8.RuneCountInString(d.Note) > MaxDeviceText {
			return false
		}
		if strings.Join(strings.Fields(d.Name), " ") != d.Name { // a page doesn't show such spaces
			return false
		}
		for _, text := range []string{d.Name, d.Type, d.Address, d.Version, d.Problem, d.Note} {
			if strings.ContainsFunc(text, unseen) {
				return false
			}
		}
	}
	return true
}

// unseen reports whether a character is one that nobody sees, that ends a line or turns the text
// around, or that looks like a space. With it, one device could look like another one on the page of
// the server. A character that Unicode doesn't have yet is none of these: a newer relay may know it.
func unseen(r rune) bool {
	return r != ' ' && unicode.IsSpace(r) || r == '\u2800' || // the last one is an empty Braille pattern
		unicode.In(r, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// tellDevices sends the list at once and then again and again, until ctx ends.
func (r *Relay) tellDevices(ctx context.Context, w wire) {
	for {
		list := deviceList(r.Devices(ctx))
		if ctx.Err() != nil {
			return
		}
		if len(list) > MaxDevices || !list.ok() {
			r.Log.Error("the server gets no list of devices: there are too many, or a text in it is missing, too long, or holds characters that nobody sees", "devices", len(list), "most", MaxDevices)
		} else if err := w.send(ctx, message{Kind: kindDevices, Devices: list}); err != nil {
			return // the connection is over
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.times.devices):
		}
	}
}

// Devices returns what the relay last said about its devices, and when. The time is zero
// until it said something. Older relays never do.
func (c *Conn) Devices() ([]Device, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.devices, c.told
}

func (c *Conn) keepDevices(list []Device) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.devices, c.told = list, time.Now()
}
