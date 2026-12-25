// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/rules"
)

// answer is what is known about a question.
type answer = rules.Answer

const (
	no       = rules.No
	cantTell = rules.CantTell
	yes      = rules.Yes
)

// neededFor are the fields without which a question about a policy can't be answered.
var neededFor = map[rules.Question][]string{
	rules.WhetherOn:      {"status"},
	rules.WhoGoesWhere:   whomFields,
	rules.WhatComesFirst: append(slices.Clone(whomFields), "schedule"),
}

// lists has what the policy says about itself: what it does, where, and for whom.
func (p Policy) lists() rules.Rule {
	r := rules.Rule{
		Action: p.Action,
		In:     listOf(p.From, "any"), Out: listOf(p.To, "any"),
		Paths:    []rules.Path{{From: p.src(false), To: p.dst(false)}, {From: p.src(true), To: p.dst(true)}},
		Services: listOf(p.Services, "ALL"),
		Limited:  p.limited(),
		Ends:     p.Expires != "",
	}
	r.Services.Not = p.negates("service")
	for q, fields := range neededFor {
		if missing := p.firstMissing(fields); missing != "" {
			if r.Unknown == nil {
				r.Unknown = map[rules.Question]string{}
			}
			r.Unknown[q] = missing
		}
	}
	switch {
	case r.Unknown[rules.WhetherOn] != "":
	case p.Enabled:
		r.On = yes
	default:
		r.On = no
	}
	if p.Schedule != "always" {
		r.Period = p.Schedule
	}
	return r
}

// listOf is a list of names. word is what FortiOS calls everything there.
func listOf(names []string, word string) rules.List {
	return rules.List{Names: names, All: slices.Contains(names, word)}
}

// src and dst are the two sides of the policy in IPv4, or in IPv6 with six.
func (p Policy) src(six bool) rules.List {
	if six {
		return p.side("srcaddr6", p.Sources6, "internet-service6-src", p.from6)
	}
	return p.side("srcaddr", p.Sources, "internet-service-src", p.SourceServices)
}

func (p Policy) dst(six bool) rules.List {
	if six {
		return p.side("dstaddr6", p.Destinations6, "internet-service6", p.to6)
	}
	return p.side("dstaddr", p.Destinations, "internet-service", p.InternetServices)
}

func (p Policy) side(field string, addresses []string, internet string, services []string) rules.List {
	if len(services) > 0 {
		return rules.List{Names: services, Makers: true, Not: p.negates(internet)}
	}
	l := listOf(addresses, "all")
	l.Not, l.Unclear = p.negates(field), slices.Contains(p.unclearLists, field)
	l.Nobody = !slices.ContainsFunc(addresses, func(n string) bool { return n != "none" })
	return l
}

// negates reports whether a list of the policy is negated. Without the names of the lists, any
// of them can be.
func (p Policy) negates(field string) bool {
	return p.Negated && (p.negatedLists == nil || slices.Contains(p.negatedLists, field))
}

// limited reports whether the policy applies to less than its interfaces, addresses, internet
// services, services and schedule say.
func (p Policy) limited() bool {
	return len(p.Users) > 0 || slices.ContainsFunc(p.OtherLimits, func(l string) bool {
		field, _, _ := strings.Cut(l, ":")
		return field != "internet-service6" && field != "internet-service6-src"
	})
}
