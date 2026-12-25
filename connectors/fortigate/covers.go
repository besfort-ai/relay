// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/checks"
)

// answer is what the names in two policies tell about them.
type answer int

const (
	no answer = iota
	cantTell
	yes
)

// side is one list of a policy: its sources or destinations in IPv4 or IPv6, or its services.
type side struct {
	names    []string
	internet bool // the names are internet services, which take the place of addresses
	negated  bool // the policy is for everything but the names
	unclear  bool // the names may stand for everything, or nearly
}

// nothing reports whether the list lets nothing through: it is empty, or everything is negated.
func (s side) nothing(word string) bool {
	return len(s.names) == 0 || s.negated && !s.internet && slices.Contains(s.names, word)
}

// everything reports whether nothing is left out. word is what FortiOS calls that.
func (s side) everything(word string) bool {
	return !s.internet && !s.negated && slices.Contains(s.names, word)
}

// open says whether the list lets everything through. A negated one lets through all but its
// names, and nobody knows here how much that is.
func (s side) open(word string) answer {
	switch {
	case s.everything(word):
		return yes
	case s.negated && !s.nothing(word), s.unclear:
		return cantTell
	}
	return no
}

// finder reports whether a name is in the list. For many questions about a long list it makes a map,
// because two long lists would take minutes otherwise. For a few questions the map takes longer.
func finder(list []string, questions int) func(name string) bool {
	if questions < 10 || len(list) < 10 || len(list)*questions < 1000 {
		return func(name string) bool { return slices.Contains(list, name) }
	}
	all := make(map[string]bool, len(list))
	for _, n := range list {
		all[n] = true
	}
	return func(name string) bool { return all[name] }
}

// allIn reports whether every name of small is in big, and shared whether one is in both.
func allIn(small, big []string) bool {
	found := finder(big, len(small))
	return !slices.ContainsFunc(small, func(n string) bool { return !found(n) })
}

func shared(a, b []string) bool { return slices.ContainsFunc(b, finder(a, len(b))) }

// covers says whether a has everything that b has.
func (a side) covers(b side, word string) answer {
	result := a.coversByName(b, word)
	if result == no && a.unclear && !a.negated {
		return cantTell // a may have everything
	}
	return result
}

func (a side) coversByName(b side, word string) answer {
	switch {
	case a.everything(word):
		return yes
	case len(a.names) == 0 || len(b.names) == 0:
		if len(a.names) == len(b.names) {
			return yes
		}
		return no
	case b.everything(word), a.nothing(word):
		return no
	case a.internet && b.internet && (slices.Contains(a.names, someService) || slices.Contains(b.names, someService)):
		return cantTell
	case a.negated && b.negated:
		if a.internet == b.internet && !a.internet && allIn(a.names, b.names) {
			return yes
		}
		return cantTell
	case a.negated:
		if a.internet == b.internet && shared(a.names, b.names) {
			return no
		}
		return cantTell
	case b.negated || a.internet != b.internet || !allIn(b.names, a.names):
		return no
	case a.internet: // a predefined and an own one can have the same name
		return cantTell
	}
	return yes
}

// src and dst are the two sides of the policy in IPv4, or in IPv6 with six.
func (p Policy) src(six bool) side {
	if six {
		return p.side("srcaddr6", p.Sources6, "internet-service6-src", p.from6)
	}
	return p.side("srcaddr", p.Sources, "internet-service-src", p.SourceServices)
}

func (p Policy) dst(six bool) side {
	if six {
		return p.side("dstaddr6", p.Destinations6, "internet-service6", p.to6)
	}
	return p.side("dstaddr", p.Destinations, "internet-service", p.InternetServices)
}

func (p Policy) side(field string, addresses []string, internet string, services []string) side {
	if len(services) > 0 {
		return side{names: services, internet: true, negated: p.negates(internet)}
	}
	return side{addresses, false, p.negates(field), slices.Contains(p.unclearLists, field)}
}

func (p Policy) services() side { return side{names: p.Services, negated: p.negates("service")} }

// ports is the side of the services. An internet service as the destination has ports of its own,
// which nobody knows here. The services of the policy don't count then.
func (p Policy) ports(six bool) side {
	if to := p.dst(six); to.internet {
		return side{names: []string{someService}, internet: true, negated: to.negated}
	}
	return p.services()
}

// open says whether the policy lets everybody in, to everywhere and on every port. IPv4 and IPv6
// have lists of their own, and one of them is enough. every says that its services open every port
// together, whatever they are called. some is the same for a policy that has a source, but not all.
func (p Policy) open(every bool) (all, some answer) {
	all, some = no, no
	for _, six := range []bool{false, true} {
		from, ports := p.src(six), p.ports(six)
		wide := ports.open("ALL")
		if every && !ports.negated {
			wide = yes
		}
		wide = min(wide, p.dst(six).open("all"))
		all = max(all, min(from.open("all"), wide))
		switch {
		case from.nothing("all"), !from.internet && !from.negated && !slices.ContainsFunc(from.names, func(n string) bool { return n != "none" }):
			// It is for nobody.
		case from.negated && from.unclear: // what is kept out may be everybody
			some = max(some, min(cantTell, wide))
		default:
			some = max(some, wide)
		}
	}
	return all, some
}

// letsIn says whether the policy opens one of these services to everybody, and where that leads. A
// list that leads nowhere opens nothing, whoever may use it. When IPv4 is open for sure and IPv6
// only maybe, only the destinations of IPv4 are named, and the other way round. unclear says that
// there is such a maybe.
func (p Policy) letsIn(services []string) (result answer, where []side, unclear bool) {
	for _, six := range []bool{false, true} {
		to, ports := p.dst(six), p.ports(six)
		one := p.src(six).open("all")
		switch {
		case to.nothing("all"), ports.nothing("ALL"):
			one = no
		case ports.internet, ports.negated: // nobody knows here which services these are
			one = min(one, cantTell)
		case !shared(services, ports.names):
			one = no
		case to.negated && to.unclear: // what is kept out may be everything
			one = min(one, cantTell)
		}
		unclear = unclear || one == cantTell
		if one > result {
			result, where = one, nil
		}
		if one != no && one == result {
			where = append(where, to)
		}
	}
	return result, where, unclear
}

// places describes destinations for a sentence. What is left out comes last, so that nobody reads a
// destination after it as left out too.
func places(all []side) string {
	var out, but []string
	for _, s := range all {
		list, text := &out, strings.Join(checks.Names(s.names), ",")
		if s.negated {
			list, text = &but, "everything but "+text
		}
		if !slices.Contains(*list, text) { // often IPv4 and IPv6 have the same
			*list = append(*list, text)
		}
	}
	return strings.Join(append(out, but...), " and ")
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

// covers reports whether policy a matches every packet policy b matches, for sure.
func covers(a, b Policy) bool { return hides(a, b) == yes }

// hides says whether policy a matches every packet policy b matches, judged by the names of the
// objects only. IPv4 and IPv6 have lists of their own, so each of the two has to be covered.
func hides(a, b Policy) answer {
	if !a.Enabled || a.Schedule != "" && a.Schedule != "always" && a.Schedule != b.Schedule ||
		!setCovers(a.From, b.From, "any") || !setCovers(a.To, b.To, "any") {
		return no
	}
	result, applies, perhaps := yes, false, false
	for _, six := range []bool{false, true} {
		from, to := b.src(six), b.dst(six)
		if from.nothing("all") || to.nothing("all") || !to.internet && len(b.Services) > 0 && b.services().nothing("ALL") {
			continue // b lets nothing of this kind through
		}
		one, mine := yes, a.dst(six)
		reach := mine.covers(to, "all")
		if mine.internet && mine.negated && !to.internet && !b.services().everything("ALL") {
			reach = max(reach, cantTell) // what a leaves out has ports of its own, maybe others than b's
		}
		one = min(one, a.src(six).covers(from, "all"), reach)
		if !mine.internet {
			ports := a.services().covers(b.ports(six), "ALL")
			if to.internet && !to.negated && !a.services().nothing("ALL") {
				ports = max(ports, cantTell) // the internet service may have no other ports than these
			}
			one = min(one, ports)
		}
		if one == no && (from.negated && from.unclear || to.negated && to.unclear) {
			perhaps = true // what b leaves out may be everything, and then b lets nothing of this kind through
			continue
		}
		result, applies = min(result, one), true
	}
	if !applies {
		return no
	}
	if perhaps || a.limited() || a.Expires != "" {
		return min(result, cantTell)
	}
	return result
}

// setCovers reports whether every name of b is in a, or a has the wildcard.
func setCovers(a, b []string, wildcard string) bool {
	return side{names: a}.covers(side{names: b}, wildcard) == yes
}
