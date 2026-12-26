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
	"time"

	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/internal/rules"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// TrafficArgs is the traffic that somebody asks about.
type TrafficArgs struct {
	Device        string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	SourceIP      string `json:"source_ip" jsonschema:"The IP address that begins the connection."`
	DestinationIP string `json:"destination_ip" jsonschema:"The IP address that it goes to. Both must be IPv4, or both IPv6."`
	Port          int    `json:"port" jsonschema:"The port that it goes to, such as 443."`
	Protocol      string `json:"protocol,omitempty" jsonschema:"tcp or udp. Default tcp."`
	From          string `json:"from_interface,omitempty" jsonschema:"The interface or zone on which it comes in. Leave out when source_ip is in the network of an interface."`
	To            string `json:"to_interface,omitempty" jsonschema:"The interface or zone on which it goes out. Leave out when destination_ip is in the network of an interface. For the internet, name the interface that leads there."`
}

// Decision is what the rules say about some traffic.
type Decision struct {
	VersionNote string `json:"version_note,omitempty"`
	Device      string `json:"device"`
	From        string `json:"from_interface"`
	To          string `json:"to_interface"`
	// Result is the action that the traffic gets by the rules, or "not known".
	Result string `json:"result"`
	// Rule is the first one that fits for sure. nil means that none does.
	Rule  *Policy `json:"rule,omitempty"`
	Place int     `json:"place,omitempty"`
	// Before are the rules above it that may fit. If one does, it decides.
	Before     []nearRule `json:"may_come_first,omitempty"`
	MoreBefore int        `json:"more_may_come_first,omitempty"`
	Near       []nearRule `json:"nearly,omitempty"`
	Checked    int        `json:"rules_checked"`
	Note       string     `json:"decision_note"`
}

// nearRule is another rule that somebody should know about, and why.
type nearRule struct {
	ID     *int   `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	Place  int    `json:"place"`
	Action string `json:"action"`
	// Unsure is what nobody can tell from here.
	Unsure []string `json:"unsure,omitempty"`
	Why    string   `json:"why,omitempty"`
}

const (
	notKnown    = "not known"
	shownBefore = 20
	shownNear   = 5
)

func (a TrafficArgs) check(h *guard.Hide) (from, to netip.Addr, err error) {
	from, err1 := oneAddress("source_ip", a.SourceIP, h)
	to, err2 := oneAddress("destination_ip", a.DestinationIP, h)
	switch {
	case err1 != nil || err2 != nil:
		return from, to, errors.Join(err1, err2)
	case !from.IsValid() || !to.IsValid():
		err = errors.New("source_ip and destination_ip are both needed")
	case from.Is4() != to.Is4():
		err = errors.New("source_ip and destination_ip must both be IPv4 or both be IPv6")
	case a.Port < 1 || a.Port > 65535:
		err = errors.New("port must be a number from 1 to 65535")
	case !slices.Contains([]string{"", "tcp", "udp"}, strings.ToLower(a.Protocol)):
		err = errors.New("protocol must be tcp or udp")
	default:
		return from, to, nil
	}
	return from, to, &sdk.ArgError{Err: err}
}

// Decide says which rule decides about some traffic, as far as the relay can know it.
func (c *Client) Decide(ctx context.Context, a TrafficArgs) (*Decision, error) {
	h := c.shown(ctx)
	from, to, err := a.check(h)
	if err != nil {
		return nil, err
	}
	all, err := c.Policies(ctx)
	if err != nil {
		return nil, err
	}
	var doubts []string // why the rules alone don't say what happens
	unread := func(what string, err error) error {
		if doubt := "The relay could not read " + what + "."; err != nil && !slices.Contains(doubts, doubt) {
			doubts = append(doubts, doubt)
		}
		return ctx.Err()
	}
	net, err := c.network(ctx, unread)
	if err != nil {
		return nil, err
	}
	d := &Decision{Device: c.name, From: net.named(h, a.From), To: net.named(h, a.To)}
	var assumed []string
	for _, x := range []struct {
		field, address string
		ip             netip.Addr
		name           *string
	}{{"from_interface", "source_ip", from, &d.From}, {"to_interface", "destination_ip", to, &d.To}} {
		if certain(*x.name) {
			continue
		}
		if *x.name, err = net.behind(x.ip); err != nil {
			return nil, &sdk.ArgError{Err: fmt.Errorf("%s is needed: %w. The relay does not read the routes. list_interfaces shows the interfaces; for the internet, take the one that leads there", x.field, err)}
		}
		assumed = append(assumed, fmt.Sprintf("%s was not given, so the relay took the interface that has %s in its network. If a route leads another way, ask again with the right one.", x.field, x.address))
	}
	ask, notes, err := c.questions(ctx, all, PolicyArgs{From: d.From, To: d.To, SourceIP: a.SourceIP, DestinationIP: a.DestinationIP}, &net)
	if err != nil {
		return nil, err
	}
	services, err := c.Services(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		notes = append(notes, "The relay could not read the services, so more rules than usual can be unsure.")
	}
	ask = append(ask, opens(services, a, err == nil))

	var settings struct {
		Mode string `json:"ngfw-mode"`
	}
	_, err = c.get(ctx, PathSettings, &settings)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		doubts = append(doubts, "The relay could not read whether the FortiGate works with rules by application (NGFW mode). The reason: "+err.Error()+".")
	case settings.Mode != "profile-based":
		doubts = append(doubts, "The FortiGate works with rules by application (NGFW mode), or does not say that it doesn't. Then rules that the relay does not read decide too.")
	}
	if net.owns(to) {
		doubts = append(doubts, "destination_ip is an address of the FortiGate itself. About traffic to it, these rules decide only when a virtual IP leads on from there.")
	}
	if net.owns(from) {
		doubts = append(doubts, "source_ip is an address of the FortiGate itself. What it sends itself passes without these rules.")
	}
	if to.IsMulticast() || net.broadcast(to) {
		doubts = append(doubts, "destination_ip is for many devices at once. These rules do not decide about multicast and broadcast.")
	}
	if len(all) == 0 {
		doubts = append(doubts, "The FortiGate sent no rules at all. The key may lack the right to read them.")
	}
	for i := range all {
		p := &all[i]
		back := func(names []string, side string) bool { return net.leads(names, net.with(side), false) != no }
		if p.Enabled && p.Action == "ipsec" && p.inbound && back(p.To, d.From) && back(p.From, d.To) {
			doubts = append(doubts, "A rule with the action ipsec can let traffic in through its VPN in the other direction too.")
			break
		}
	}
	if why, err := c.outside(ctx, net, d.From, to); err != nil {
		return nil, err
	} else if why != "" {
		doubts = append(doubts, why)
	}
	if net.together(d.From, d.To) {
		doubts = append(doubts, "Both sides are the same interface or zone. Such traffic can pass without a rule.")
	}
	doubts = append(doubts, c.walk(d, all, append(ask, conditions(time.Now())...), !strings.EqualFold(a.Protocol, "udp"))...)
	if len(doubts) > 0 {
		d.Result = notKnown
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.Note = strings.Join(slices.Concat(assumed, []string{d.says()}, doubts, notes, []string{
		"This is what the rules say, not what the FortiGate did. The relay does not see routes, policy routes, central NAT or DoS rules, and a security profile can still stop what a rule allows. It takes the schedule always as FortiOS brings it along.",
	}), " ")
	c.mu.Lock()
	d.VersionNote = VersionNote(c.version)
	c.mu.Unlock()
	return d, nil
}

// walk looks at the rules in the order of the FortiGate. doubts are why the action of one that fits doesn't say what
// happens.
func (c *Client) walk(d *Decision, all []Policy, ask []question, tcp bool) (doubts []string) {
	var later, near []nearRule   // a rule that would fit if it came first says more than one for something else
	actions := map[string]bool{} // what can happen to the traffic
	does := func(p *Policy) string {
		if p.missing([]string{"action"}) {
			return unknownAction
		}
		return actionName(p.Action)
	}
	may := func(p *Policy) {
		doubt := ""
		switch {
		case p.toProxy && tcp:
			doubt = "A rule that can fit hands web traffic to the web proxy of the FortiGate, and the proxy has rules of its own."
		case p.Action == "ipsec" && !p.outbound:
			doubt = "A rule that can fit has the action ipsec, but lets nothing into its VPN from this side."
		}
		if doubt != "" && !slices.Contains(doubts, doubt) {
			doubts = append(doubts, doubt)
		}
		actions[does(p)] = true
	}
	for i := range all {
		p := all[i]
		if !p.Enabled {
			continue
		}
		d.Checked++
		var misses, unsure []string
		for _, q := range ask {
			switch q.fits(&p) {
			case no:
				misses = append(misses, q.name)
			case cantTell:
				unsure = append(unsure, q.name)
			}
		}
		r := nearRule{ID: known(p.ID, "policyid", p.NotSent), Name: p.Name, Place: i + 1, Action: does(&p), Unsure: unsure}
		switch {
		case len(misses) == 1 && len(unsure) == 0:
			r.Why = "everything fits but " + misses[0]
			near = append(near, r)
		case len(misses) > 0:
		case d.Rule != nil:
			if len(unsure) == 0 && r.Action != does(d.Rule) {
				r.Why = "it fits, but stands further down"
				later = append(later, r)
			}
		case len(unsure) > 0:
			may(&p)
			if len(d.Before) < shownBefore {
				d.Before = append(d.Before, r)
			} else {
				d.MoreBefore++
			}
		default:
			may(&p)
			d.Rule, d.Place = &p, i+1
		}
	}
	d.Near = append(later, near...)
	d.Near = d.Near[:min(len(d.Near), shownNear)]
	if d.Rule == nil {
		actions["deny"] = true // what no rule allows, the FortiGate blocks
	}
	d.Result = notKnown
	for action := range actions {
		if len(actions) == 1 && action != unknownAction {
			d.Result = action
		}
	}
	return doubts
}

// says is the answer in one sentence.
func (d *Decision) says() string {
	switch {
	case d.Rule == nil && d.Before == nil:
		return "No rule fits, and what no rule allows, the FortiGate blocks."
	case d.Rule == nil:
		return "No rule fits for sure. One in may_come_first can fit: unsure says what nobody can tell from here. If none does, the FortiGate blocks the traffic."
	case d.Before == nil:
		return "This is the first enabled rule that fits in everything."
	}
	return "This is the first enabled rule that fits for sure. If one in may_come_first fits, that one decides: unsure says what nobody can tell from here."
}

// conditions are what else has to be true for a rule to apply.
func conditions(now time.Time) []question {
	return []question{
		{"status", func(p *Policy) answer {
			if p.missing([]string{"status"}) {
				return cantTell
			}
			return yes
		}},
		{"schedule", func(p *Policy) answer {
			if p.missing([]string{"schedule"}) || p.Schedule != "always" {
				return cantTell
			}
			return yes
		}},
		{"expires", func(p *Policy) answer {
			switch {
			case p.Expires == "" && !p.missing([]string{"policy-expiry"}):
				return yes
			case p.ends.IsZero():
				return cantTell
			case now.Before(p.ends):
				return yes
			}
			return no
		}},
		{"users", func(p *Policy) answer {
			if len(p.Users) > 0 || p.missing([]string{"users", "groups", "fsso-groups"}) {
				return cantTell
			}
			return yes
		}},
		{"other_limits", func(p *Policy) answer {
			for _, limit := range p.OtherLimits {
				field, _, _ := strings.Cut(limit, ":")
				if field != "internet-service6" && field != "internet-service6-src" { // those are a question of the address
					return cantTell
				}
			}
			for _, field := range p.NotSent { // of the lists, the other questions say it
				if slices.Contains(neededFor[rules.WhatComesFirst], field) && !slices.Contains(asked, field) {
					return cantTell
				}
			}
			return yes
		}},
	}
}

// asked are the fields that the other questions look at.
var asked = append(slices.Clone(policyLists), append(slices.Clone(matchFields), "schedule", "srcaddr6-negate", "dstaddr6-negate", "internet-service6", "internet-service6-src")...)

// opens asks whether the services of a rule have the port. read is false when some could not be read.
func opens(list []Service, a TrafficArgs, read bool) question {
	services := map[string]Service{}
	if read {
		services["ALL"] = Service{Name: "ALL", Protocol: "IP", Number: new(int64)} // FortiOS has it itself
	}
	for _, s := range list {
		services[s.Name] = s
	}
	udp := strings.EqualFold(a.Protocol, "udp")
	found := map[string]answer{} // many rules name the same service
	return question{"service", func(p *Policy) answer {
		if len(p.Services) == 0 || len(p.InternetServices) > 0 || len(p.to6) > 0 || p.missing([]string{"service", "service-negate", "internet-service"}) {
			return cantTell // an internet service brings its own ports
		}
		result := no
		for _, name := range p.Services {
			one, ok := found[name]
			if !ok {
				one = carriesPort(services, name, udp, a.Port, map[string]bool{})
				found[name] = one
			}
			result = max(result, one)
		}
		if p.negates("service") {
			result = -result // yes and no change places
		}
		return result
	}}
}

// carriesPort says whether a service has the port, also through the groups in it. seen are those it already looked at.
func carriesPort(services map[string]Service, name string, udp bool, port int, seen map[string]bool) answer {
	if seen[name] {
		return no
	}
	seen[name] = true
	s, there := services[name]
	switch {
	case !there, s.ByApp:
		return cantTell
	}
	result := no
	if len(s.NotSent) > 0 {
		result = cantTell
	}
	switch {
	case s.Kind == "group":
		for _, m := range s.Members {
			result = max(result, carriesPort(services, m, udp, port, seen))
		}
	case s.Protocol == "IP" && s.Number != nil:
		if n := *s.Number; n == 0 || n == 6 && !udp || n == 17 && udp {
			result = yes
		}
	case strings.HasPrefix(s.Protocol, "ICMP"):
		return no
	case strings.HasPrefix(s.Protocol, "TCP"):
		for _, part := range strings.Fields(map[bool]string{false: s.TCP, true: s.UDP}[udp]) {
			from, to, ok := ports(part)
			_, source, limited := strings.Cut(part, ":")
			switch {
			case !ok:
				result = max(result, cantTell)
			case port < from || to < port:
			case limited && source != "1-65535" && source != "0-65535": // nobody asked for the port of the sender
				result = max(result, cantTell)
			default:
				result = yes
			}
		}
	default: // for the web proxy
		return cantTell
	}
	if len(s.OnlyTo) > 0 {
		result = min(result, cantTell)
	}
	return result
}

// networksOf are the IPv4 networks of an interface.
func (i Interface) networksOf() (all []netip.Prefix) {
	for _, text := range append([]string{i.Address}, secondOf(i)...) {
		if p, err := netip.ParsePrefix(text); err == nil {
			all = append(all, p)
		}
	}
	return all
}

func secondOf(i Interface) (all []string) {
	for _, s := range i.SecondAddresses {
		all = append(all, s.Address)
	}
	return all
}

// behind is the interface in whose network an address is. With several, the smallest network counts, as in the routes.
func (n network) behind(ip netip.Addr) (string, error) {
	var names []string
	smallest := -1
	for name, i := range n.ports {
		if name == "" || n.elsewhere(name) || i.Status == "down" {
			continue
		}
		for _, p := range i.networksOf() {
			if !p.Contains(ip) || p.Bits() < smallest {
				continue
			}
			if p.Bits() > smallest {
				names, smallest = nil, p.Bits()
			}
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	switch {
	case ip.Is6():
		return "", errors.New("the relay does not read the IPv6 networks of the interfaces")
	case len(names) == 0:
		return "", errors.New("the address is in no network of an interface")
	case len(names) > 1:
		return "", errors.New("the address is in the network of more than one interface")
	}
	return names[0], nil
}

// named is the real name of an interface or a zone that somebody gives as an answer showed it. When that isn't clear,
// the questions about the rules say so.
func (n network) named(h *guard.Hide, asked string) string {
	if name, err := asShown(h, asked, func(yield func(string) bool) {
		for name := range n.ports {
			if !yield(name) {
				return
			}
		}
		for name := range n.zones {
			if !yield(name) {
				return
			}
		}
	}); err == nil {
		return name
	}
	return asked
}

// owns reports whether this is an address of the FortiGate itself.
func (n network) owns(ip netip.Addr) bool {
	for _, i := range n.ports {
		if slices.Contains(i.own, ip) || slices.ContainsFunc(i.networksOf(), func(p netip.Prefix) bool { return p.Addr() == ip }) {
			return true
		}
	}
	return false
}

func (n network) broadcast(ip netip.Addr) bool {
	if ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	for _, i := range n.ports {
		for _, p := range i.networksOf() {
			if p.Bits() < 31 && p.Contains(ip) && !p.Contains(ip.Next()) {
				return true
			}
		}
	}
	return false
}

// together reports whether two names stand for the same interface or zone, or for two sides of one zone.
func (n network) together(a, b string) bool {
	if rules.Shared(n.with(a), n.with(b)) || slices.Contains(n.zones[a], b) || slices.Contains(n.zones[b], a) {
		return true
	}
	for _, members := range n.zones {
		if slices.Contains(members, a) && slices.Contains(members, b) {
			return true
		}
	}
	return false
}

// outside says why the rules don't decide about an address that a virtual IP leads on, or that may be one. from is
// where the traffic comes in.
func (c *Client) outside(ctx context.Context, n network, from string, ip netip.Addr) (why string, _ error) {
	all, err := c.forwards(ctx, ip.Is6())
	if err != nil {
		return "The relay could not read the virtual IPs, so destination_ip can be the outside address of one.", ctx.Err()
	}
	for _, v := range all {
		if v.Kind != "forward" || v.Enabled != nil && !*v.Enabled {
			continue
		}
		unclear := len(v.Outside) == 0
		for _, text := range v.Outside {
			low, high, ranged := strings.Cut(text, "-")
			from, err := netip.ParseAddr(low)
			to := from
			if ranged && err == nil {
				to, err = netip.ParseAddr(high)
			}
			if err != nil || slices.Contains(v.objects, text) || from == to && from.IsUnspecified() { // an object, or the address that the interface has at the moment
				unclear = true
			} else if from.Compare(ip) <= 0 && ip.Compare(to) <= 0 {
				return "destination_ip is the outside address of a virtual IP. A rule for all destinations doesn't have to count for it: look at the rules that name the virtual IP, and see list_nat_rules for the address and the port inside.", ctx.Err()
			}
		}
		if unclear && (len(v.Interfaces) == 0 || slices.ContainsFunc(v.Interfaces, func(in string) bool { return !certain(in) || n.together(in, from) })) {
			why = "The outside address of a virtual IP is not known, and destination_ip can be that one."
		}
	}
	return why, ctx.Err()
}
