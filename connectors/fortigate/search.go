// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// AddressArgs adds a search to list_address_objects.
type AddressArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Search string `json:"search,omitempty" jsonschema:"Only objects and groups with this text in the name, value, members, interface or comment, in upper or lower case. Or one IPv4 address: then those that hold it."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// foundObjects is a page of the objects that fit, and what somebody has to know about them.
type foundObjects struct {
	*Page[Address]
	OnDevice int    `json:"objects_on_device"`
	Unsure   int    `json:"unsure_objects"` // how many of total may not fit
	Note     string `json:"search_note"`
}

// search is what somebody looks for: a text, or one address.
type search struct {
	text  string // in lower case
	ip    netip.Addr
	known map[string]bool // many entries can name the same thing
}

func newSearch(text string) (*search, error) {
	s := &search{text: strings.ToLower(strings.TrimSpace(guard.Visible(text))), known: map[string]bool{}}
	if n := utf8.RuneCountInString(s.text); n < 2 || n > 200 {
		return nil, &sdk.ArgError{Err: errors.New("search needs a text of 2 to 200 characters")}
	}
	// The relay shows one address as 10.0.0.5/32, so somebody can ask for it like that too.
	if ip, err := netip.ParsePrefix(s.text); err == nil && ip.IsSingleIP() {
		s.ip = ip.Addr().Unmap()
	} else if ip, err := netip.ParseAddr(s.text); err == nil {
		s.ip = ip.Unmap()
	}
	return s, nil
}

// in says whether one of the texts has the one that somebody looks for. It looks at them as they are
// shown: a hit in a text that the output check hides would tell what is in it.
func (s *search) in(ctx context.Context, texts ...string) bool {
	return slices.ContainsFunc(texts, func(t string) bool {
		hit, ok := s.known[t]
		if !ok {
			clean, hidden := guard.Text(ctx, t)
			hit = hidden == "" && strings.Contains(strings.ToLower(clean), s.text)
			s.known[t] = hit
		}
		return hit
	})
}

// check refuses what can't be asked, before the FortiGate is asked anything.
func (a AddressArgs) check() error {
	if a.Search == "" {
		return nil
	}
	s, err := newSearch(a.Search)
	if err == nil && s.ip.Is6() {
		return &sdk.ArgError{Err: errors.New("list_address_objects shows only IPv4 objects; to find the rules for an IPv6 address, use source_ip and destination_ip of list_firewall_rules")}
	}
	return err
}

// objectsFor answers list_address_objects with a search.
func (c *Client) objectsFor(ctx context.Context, all []Address, a AddressArgs) (any, error) {
	s, err := newSearch(a.Search)
	if err != nil {
		return nil, err
	}
	fits := func(o *Address) answer {
		switch {
		case s.in(ctx, append(slices.Concat(o.Members, o.Excluded), o.Name, o.Value, o.Interface, o.Comment)...):
			return yes
		case o.textLeftOut, slices.ContainsFunc(o.NotSent, func(f string) bool { return f != "exclude" }):
			return cantTell
		}
		return no
	}
	if !slices.ContainsFunc(all, func(o Address) bool { return o.Kind != "group" }) {
		return nil, c.noAddresses(PathAddresses)
	}
	if s.ip.IsValid() {
		objects, err := c.AddressObjects(ctx, false)
		if err != nil {
			return nil, err
		}
		book := newAddressBook(objects, false, 0)
		fits = func(o *Address) answer { return book.has(ctx, o.Name, s.ip) }
	}
	// The object with only this address comes first, then what holds it, and last what may hold it.
	var single, sure, unsure []Address
	valueless := 0
	for _, o := range all {
		if o.Kind != "group" && o.Value == "" && len(o.NotSent) == 0 {
			valueless++
		}
		switch fits(&o) {
		case yes:
			if ip := s.ip.String(); o.Value == ip+"/32" || o.Value == ip+"-"+ip {
				single = append(single, o)
			} else {
				sure = append(sure, o)
			}
		case cantTell:
			o.Unsure = true
			unsure = append(unsure, o)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fit := slices.Concat(single, sure, unsure)
	p, err := notedPage(c, fit, a.Offset, a.Limit)
	if err != nil {
		return nil, err
	}
	out := &foundObjects{Page: p, OnDevice: len(all), Unsure: len(unsure)}
	var say []string
	if s.ip.IsValid() {
		if len(fit) == 0 {
			say = append(say, "No object or group holds this address. A rule can still count for it, for example one for all addresses.")
		} else if len(unsure) > 0 {
			say = append(say, "With unsure, nobody can tell from here whether it holds the address, for example because of a DNS name or a country.")
		}
	} else {
		if len(fit) == 0 {
			say = append(say, "No object or group has this text where the search looks. Try a shorter part or another spelling.")
		} else if len(unsure) > 0 {
			say = append(say, "With unsure, the FortiGate left something out, so the text could be there.")
		}
		say = append(say, "The search looks at names, values, interfaces, members and comments, not at the kind.", hiddenNote)
		if valueless > 0 {
			say = append(say, fmt.Sprintf("Of %d objects the relay shows no value, for example of those for a MAC address, so the search could not look at it.", valueless))
		}
		say = append(say, "To find the rules for an object without a fixed address, such as a DNS name, search here for the name of each group found until no new one comes. Then search list_firewall_rules for each of these names. That finds the rules that name it or its groups. A group that has it in excluded_members leaves it out, so the rules of that group are not for it. Rules for all, or for a network that it is in, count for it too: ask for its current address and use source_ip and destination_ip.")
	}
	say = append(say, "Virtual IPs are not in this list: list_nat_rules shows them.",
		"To find the rules for an address, ask list_firewall_rules with source_ip, and again with destination_ip: it looks into groups and ranges too.",
		fmt.Sprintf("%s has %d objects and groups in all.", c.Name(), len(all)))
	out.Note = strings.Join(say, " ")
	return out, nil
}

// hiddenNote stands in every answer to a text, so that it says nothing about one of the entries.
const hiddenNote = "A text that the relay hides can't be found."

// withoutText are the fields of a rule that hold no text to look for.
var withoutText = []string{"policyid", "status", "action", "nat", "logtraffic", "inspection-mode", "policy-expiry"}

// texts are the names and the comment that a rule has itself.
func (p *Policy) texts() []string {
	return append(slices.Concat(p.From, p.To, p.Sources, p.Destinations, p.Sources6, p.Destinations6, p.InternetServices, p.SourceServices,
		p.Services, p.Users, p.SecurityProfiles, p.OtherLimits), p.Name, p.Schedule, p.ProfileGroup, p.SSLInspection, p.Comment)
}
