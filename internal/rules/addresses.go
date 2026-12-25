// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"net/netip"
	"slices"
)

// Range is all addresses from one to another, both of the same IP version.
type Range struct{ From, To netip.Addr }

// PrefixRange has the addresses of a network, such as 10.0.0.0/8.
func PrefixRange(p netip.Prefix) Range {
	p = p.Masked()
	last := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(last)*8; bit++ {
		last[bit/8] |= 0x80 >> (bit % 8)
	}
	to, _ := netip.AddrFromSlice(last)
	return Range{p.Addr(), to}
}

// Lists that hold this many addresses may well be meant for everybody: half of IPv4, or about half
// of the IPv6 addresses that are handed out. In December 2026 those are nine blocks of the size /12
// and some small ones.
const (
	many4 = 1 << 31
	many6 = 1 << (128 - 10)
)

// Many is how many addresses may well be meant for everybody.
func Many(six bool) float64 {
	if six {
		return many6
	}
	return many4
}

var internet6 = PrefixRange(netip.MustParsePrefix("2000::/3")) // all addresses of the IPv6 internet are in here

// Size is how many addresses the ranges have, all of one IP version. With six it counts only those of
// the internet.
func Size(ranges []Range, six bool) (n float64) {
	for _, r := range Merged(ranges) {
		if six {
			r.From, r.To = later(r.From, internet6.From), earlier(r.To, internet6.To)
			if r.To.Less(r.From) {
				continue
			}
		}
		n += number(r.To) - number(r.From) + 1
	}
	return n
}

func later(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return b
	}
	return a
}

func earlier(a, b netip.Addr) netip.Addr {
	if b.Less(a) {
		return b
	}
	return a
}

func number(a netip.Addr) (n float64) {
	for _, b := range a.AsSlice() {
		n = n*256 + float64(b)
	}
	return n
}

// EveryAddress reports whether the ranges, all of one IP version, leave nothing out.
func EveryAddress(ranges []Range) bool {
	all := Merged(ranges)
	return len(all) == 1 && !all[0].From.Prev().IsValid() && !all[0].To.Next().IsValid()
}

// Merged returns the same addresses in order, and as few ranges as possible. IPv4 and IPv6 stay apart.
func Merged(ranges []Range) []Range {
	ranges = slices.Clone(ranges)
	slices.SortFunc(ranges, func(a, b Range) int { return a.From.Compare(b.From) })
	out := ranges[:0]
	for _, r := range ranges {
		if n := len(out); n > 0 {
			last := out[n-1].To
			if next := last.Next(); last.BitLen() == r.From.BitLen() && (!next.IsValid() || !next.Less(r.From)) {
				out[n-1].To = later(last, r.To)
				continue
			}
		}
		out = append(out, r)
	}
	return out
}
