// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/checks"
	"github.com/besfort-ai/relay/internal/rules"
)

// Severity of a review finding.
type Severity = checks.Severity

const (
	High   = checks.High
	Medium = checks.Medium
	Low    = checks.Low
	Info   = checks.Info
)

// Finding is one result of the firewall review.
type Finding struct {
	checks.Finding
	Rule           string `json:"rule"` // the name of the check from before it had an ID
	PolicyID       int    `json:"policy_id,omitempty"`
	Policies       []int  `json:"policies,omitempty"` // when it is about several policies: the number of each
	Interface      string `json:"interface,omitempty"`
	Recommendation string `json:"recommendation"`
	// Objects names what the finding is about, each with a fingerprint of what the check looked at.
	// Only a Besfort server gets it, and only when it asks.
	Objects map[string]string `json:"objects,omitempty"`

	partly   bool // Policies lacks some, because the FortiGate left out their numbers
	hiddenBy int  // the place of the earlier policy, from 1 on
}

// Report is the result of review_firewall. The relay computes it; the model
// only explains it, so small and local models give the same answer.
type Report struct {
	VersionNote      string         `json:"version_note,omitempty"`
	Device           string         `json:"device"`
	Hostname         string         `json:"hostname,omitempty"`
	Firmware         string         `json:"firmware,omitempty"`
	GeneratedAt      time.Time      `json:"generated_at"`
	PoliciesReviewed int            `json:"policies_reviewed"`
	PoliciesEnabled  *int           `json:"policies_enabled,omitempty"` // nil when the FortiGate left out the status of one
	HitCountersRead  bool           `json:"hit_counters_read"`          // for every policy that needs one
	Counts           map[string]int `json:"counts"`
	CountsByRule     map[string]int `json:"counts_by_rule"`
	// NotChecked are the checks that could not be done, or not completely.
	NotChecked []Gap     `json:"not_checked"`
	Findings   []Finding `json:"findings"`
	Admins     *Admins   `json:"admins,omitempty"` // only of a backup file
	// Checks says once for every kind of finding why it matters and how to fix it.
	Checks []*checks.Check `json:"checks"`
	Notes  []string        `json:"notes"`

	objects func(Finding) map[string]string // nil when nobody asked for them
}

// Gap says what a check could not look at, and why.
type Gap struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		if slices.ContainsFunc(r.NotChecked, func(g Gap) bool { return g.ID == c.ID }) {
			continue // one reason is enough
		}
		r.NotChecked = append(r.NotChecked, Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// alsoGap adds a reason to the one a check already has.
func (r *Report) alsoGap(reason string, c *checks.Check) {
	if i := slices.IndexFunc(r.NotChecked, func(g Gap) bool { return g.ID == c.ID }); i >= 0 {
		r.NotChecked[i].Reason += " " + reason
		return
	}
	r.gap(reason, c)
}

// forAdmins are the services for admins that should not be open to the internet.
var forAdmins = []string{"http", "https", "snmp", "ssh", "telnet"}

// ReviewPage is a part of a report. Findings holds only this page, everything
// else, such as the counts, is about the whole report.
type ReviewPage struct {
	*Report
	Total  int  `json:"total"`
	Offset int  `json:"offset"`
	More   bool `json:"more"`
}

// Page returns some of the findings. Limit 0 means 100, and 200 is the most.
func (r *Report) Page(offset, limit int) (*ReviewPage, error) {
	p, err := page(r.Device, r.Findings, offset, min(limit, 200))
	if err != nil {
		return nil, err
	}
	part := *r
	part.Findings = p.Items
	if r.objects != nil {
		part.Findings = slices.Clone(p.Items)
		for i, f := range part.Findings {
			part.Findings[i].Objects = r.objects(f)
		}
	}
	return &ReviewPage{Report: &part, Total: p.Total, Offset: p.Offset, More: p.More}, nil
}

// ReviewInput is everything the review looks at.
type ReviewInput struct {
	VDOM       string  // the one that is read, empty on a FortiGate without them
	FromBackup bool    // the input is from a backup file, not from the device
	Admins     *Admins // only in a backup file
	Device     string
	Status     *SystemStatus
	Policies   []Policy
	Services   []Service    // nil when they could not be read
	Hits       []PolicyHits // nil when the counters could not be read
	// Addresses are the address objects by name, for IPv4 and for IPv6. AddressesUnread and Addresses6Unread say why
	// some are missing.
	Addresses, Addresses6             map[string]AddressObject
	AddressesUnread, Addresses6Unread error
	Interfaces                        []Interface
	// InterfacesUnread is true when the key may not read them.
	InterfacesUnread bool
	Zones            map[string][]string // the interfaces in each zone
	// ZonesUnread, SDWANUnread, HitsUnread and ServicesUnread say why the zones, those of SD-WAN,
	// the hit counters or the services could not be read.
	ZonesUnread, SDWANUnread, HitsUnread, ServicesUnread error
	// Forwards are the virtual IPs and their groups, for IPv4 and IPv6, and ForwardsUnread says why they could not be read.
	// The review itself doesn't need them, only a server that wants to know what a finding is about.
	Forwards       [2][]NATRule
	ForwardsUnread error
	// ScheduleEnds is what the client's ScheduleEnds returns, and SchedulesUnread why that is not
	// complete.
	ScheduleEnds    map[string]time.Time
	SchedulesUnread error
	scheduleTimes   map[string][]string // see schedules
	// PasswordPolicy has the rules for passwords, and PasswordsUnread says why it could not be read.
	PasswordPolicy  *PasswordPolicy
	PasswordsUnread error
	Now             time.Time
	// StaleAfter: a policy unused for longer than this is reported. Zero means 90 days.
	StaleAfter time.Duration

	maxSteps int // see addressBook, zero means the usual limit
}

// Review runs the read-only firewall review. It never talks to the device.
func Review(in ReviewInput) *Report {
	r, _ := review(context.Background(), in) // nothing stops this one
	return r
}

// review stops when somebody ends the command or the AI client takes its question back. Each policy
// is compared with all before it, so many of them take a while.
func review(ctx context.Context, in ReviewInput) (*Report, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stale := in.StaleAfter
	if stale == 0 {
		stale = 90 * 24 * time.Hour
	}
	r := &Report{
		Device:           in.Device,
		GeneratedAt:      now,
		PoliciesReviewed: len(in.Policies),
		HitCountersRead:  in.Hits != nil,
		Counts:           map[string]int{},
		CountsByRule:     map[string]int{},
		NotChecked:       []Gap{},
		Findings:         []Finding{},
	}
	if in.Status != nil {
		r.Hostname = checks.Field(in.Status.Hostname)
		r.Firmware = in.Status.Firmware
		r.VersionNote = in.Status.VersionNote
	}

	// Without its role an interface can be one to the internet. Without its name, every name that
	// no other interface has can be this one.
	wan, maybe, others, nameless := map[string]bool{"virtual-wan-link": true}, map[string]bool{}, map[string]bool{}, false
	own := map[string]bool{} // by their role, also when no interface has the role WAN
	for _, ifc := range in.Interfaces {
		noRole := slices.Contains(ifc.NotSent, "role")
		switch {
		case slices.Contains(ifc.NotSent, "name"):
			nameless = nameless || noRole || ifc.Role == "wan"
		case noRole:
			maybe[ifc.Name] = true
		case ifc.Role == "wan":
			wan[ifc.Name] = true
		default:
			others[ifc.Name] = true
			own[ifc.Name] = ifc.Role == "lan" || ifc.Role == "dmz"
		}
	}
	noRole := len(wan) == 1 // only the SD-WAN zone is known
	unsure := len(maybe) > 0 || nameless
	// outside says whether one of the interfaces or zones faces the internet.
	outside := func(names []string) answer {
		result := no
		for _, n := range names {
			switch {
			case n == "": // the FortiGate left out which one it is
				if len(wan) > 1 || unsure {
					result = cantTell
				}
			case wan[n] || n == "any" && len(wan) > 1:
				return yes
			case maybe[n] || n == "any" && len(maybe) > 0 || nameless && !others[n]:
				result = cantTell
			}
		}
		return result
	}
	// inside reports whether traffic of your own can come in through one of these. "any" is all of
	// them, and of several, one is enough, also of those in a zone.
	inside := func(names []string) answer {
		result := no
		for _, n := range names {
			member := func(is answer) bool {
				return slices.ContainsFunc(in.Zones[n], func(m string) bool { return outside([]string{m}) == is })
			}
			switch leads := outside([]string{n}); {
			case n == "any" || leads == no || member(no) && !noRole || slices.ContainsFunc(in.Zones[n], func(m string) bool { return own[m] }): // without the role WAN, a member without a role can lead anywhere
				return yes
			case leads == cantTell || member(cantTell):
				result = cantTell
			}
		}
		if len(names) == 0 {
			return yes
		}
		return result
	}
	var zones []string                                        // those with an interface to the internet
	for _, zone := range slices.Sorted(maps.Keys(in.Zones)) { // one without a name comes first, because the others depend on it
		switch leads := outside(in.Zones[zone]); {
		case zone == "":
			nameless = nameless || leads != no
		case wan[zone]: // known already
		case leads == cantTell:
			maybe[zone] = true
		case leads == no:
			others[zone] = true
		default:
			zones = append(zones, zone)
		}
	}
	for _, zone := range zones {
		wan[zone] = true
	}

	hits, numberless := map[int]PolicyHits{}, 0
	for _, h := range in.Hits {
		if slices.Contains(h.NotSent, "policyid") {
			numberless++
		} else {
			hits[h.ID] = h
		}
	}

	var uncounted, unclear []string         // policies whose use can't be judged, and those that allow everything to nobody knows where
	var endless []string                    // policies that end, but not clearly when
	var unscheduled []string                // policies whose schedule could not be read
	limited := map[*checks.Check][]string{} // policies that would be found without their other limits

	left := map[*checks.Check]map[string][]string{} // what the FortiGate left out, such as "status of policy", and where
	lacks := func(c *checks.Check, what, where string) {
		if left[c] == nil {
			left[c] = map[string][]string{}
		}
		left[c][what] = append(left[c][what], where)
	}
	// can reports whether the entry has every field that the check needs.
	can := func(c *checks.Check, kind, name string, notSent []string) bool {
		for _, f := range notSent {
			if slices.Contains(neededFields[c], f) {
				lacks(c, f+" of "+kind, name)
				return false
			}
		}
		return true
	}

	add := func(c *checks.Check, f checks.Finding, policy int, ifc string) {
		r.Findings = append(r.Findings, Finding{Finding: f, Rule: ruleNames[c.ID], PolicyID: policy, Interface: ifc, Recommendation: c.Fix})
	}

	enabled := 0
	r.PoliciesEnabled = &enabled
	mayHide := map[int]bool{}
	var outbound []wayOut // policies for certain sources only, by the interfaces they lead to
	wayTo := map[string]int{}
	var unclearOut []string                // the same, when nobody can tell where they lead
	var unknownServices bool               // a policy may allow every port, but the services could not be read
	var serverOnly, unread []string        // policies whose encrypted traffic is not decrypted, and those where the profile isn't read
	groups := map[*checks.Check][]string{} // policies with a profile group, which the relay doesn't look into
	services := openedBy{map[string]Service{}, map[string]opened{}}
	for _, s := range in.Services {
		services.services[s.Name] = s
	}
	oneWay := in.Status == nil || countsOneWay(in.Status.Firmware)
	var oneWayUnused []string // VPN policies without hits, when nobody can tell whether they are used
	var onlyBytes []string    // policies without hits, but with traffic of a session from before the counters started
	var unresolved []string   // policies from the internet with services nobody can look into
	carries := map[bool]map[string]answer{true: {}, false: {}}
	var unclearIn, unknownIn []string // policies to a server, when nobody can tell whether from the internet, or on which ports
	in.Policies = slices.Clone(in.Policies)
	v4, v6 := newAddressBook(in.Addresses, false, in.maxSteps), newAddressBook(in.Addresses6, true, in.maxSteps)
	var decidedElsewhere elsewhere
	for i, p := range in.Policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.Enabled {
			var others elsewhere
			in.Policies[i], others = p.lookInside(ctx, v4, v6)
			if over, _, _ := in.ending(p, now); p.Action == "accept" && over == "" && !in.unscheduled(p) {
				decidedElsewhere.add(others.names...)
				decidedElsewhere.more = decidedElsewhere.more || others.more
			}
		}
	}
	forms := make([]rules.Rule, len(in.Policies))
	for i, p := range in.Policies {
		forms[i] = p.lists()
	}
	for i, p := range in.Policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rule, label := &forms[i], in.policyLabel(i)
		object := "policy " + label
		if !can(switchedOff, "policy", label, p.NotSent) { // then nobody knows whether the rest applies
			for _, c := range Checks.Checks {
				if c != switchedOff && !slices.Contains(ofDevice, c) {
					lacks(c, "status of policy", label)
				}
			}
			r.PoliciesEnabled = nil
			continue
		}
		if !p.Enabled {
			add(switchedOff, switchedOff.Found(object,
				"Disabled policy "+label,
				"The policy is switched off and matches no traffic."), p.ID, "")
			continue
		}
		enabled++
		over, when, unclearEnd := in.ending(p, now)
		if over != "" {
			add(switchedOff, switchedOff.Found(object, "Policy "+label+" has run out", over+" It matches no traffic any more."), p.ID, "")
			continue
		}
		if in.unscheduled(p) { // it can be over, and then none of the rest is true
			unscheduled = append(unscheduled, label)
			continue
		}
		if unclearEnd {
			endless = append(endless, label)
		}
		accept := p.Action == "accept"
		when = p.inside + when

		// found reports the policy when it is open for sure, and names it when a further condition
		// limits what is open.
		found := func(open answer, c *checks.Check, f checks.Finding) {
			if open != yes || p.limited() {
				limited[c] = append(limited[c], label)
				return
			}
			add(c, f, p.ID, "")
		}
		// A policy that blocks can't be one of these findings, whatever is missing.
		if accept || slices.Contains(p.NotSent, "action") {
			for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, noLogging, notInspected, unprotected} {
				can(c, "policy", label, p.NotSent)
			}
		}
		whom, to, from := !p.missing(whomFields), outside(p.To), outside(p.From)
		before := len(r.Findings)
		every := services.every(p.Services)
		rule.EveryPort = every
		open, some := rule.Open()
		if in.ServicesUnread != nil && !every && whom && accept && slices.ContainsFunc(p.Services, func(n string) bool { return !riskyInbound[n] || strings.HasPrefix(n, "ALL_") }) {
			wider := *rule
			wider.EveryPort = true // if they were every port
			all, certain := wider.Open()
			unknownServices = unknownServices || all != no || certain != no && to != no && inside(p.From) != no
		}
		wide := "service ALL"
		if every && !slices.Contains(p.Services, "ALL") {
			wide = "every port, through " + strings.Join(checks.Names(p.Services), ",")
		}
		switch {
		case !whom || !accept:
		case open == yes || open == cantTell && (some != yes || to != yes || from != no):
			c, title := allowsEverything, "Policy "+label+" allows everything"
			if to == yes && from == no {
				c, title = allowsAllOutbound, "Outbound policy "+label+" allows every service to the internet"
			}
			if wide != "service ALL" { // TCP and UDP are not everything
				title = "Policy " + label + " allows every port from everywhere to everywhere"
				if c == allowsAllOutbound {
					title = "Outbound policy " + label + " allows every port to the internet"
				}
			}
			if open == yes && !p.limited() && to != no && from != yes && (to == cantTell || from == cantTell) {
				unclear = append(unclear, label)
			} else {
				found(open, c, c.Found(object, title,
					fmt.Sprintf("Source all, destination all, %s, from %s to %s.%s", wide, strings.Join(checks.Names(p.From), ","), strings.Join(checks.Names(p.To), ","), when)))
			}
		case some == no || to == no || inside(p.From) == no: // it doesn't lead to the internet, or all of it comes from there
		case some == cantTell || p.limited():
			limited[allowsAllOutbound] = append(limited[allowsAllOutbound], label)
		case to == cantTell || inside(p.From) == cantTell:
			unclearOut = append(unclearOut, label)
		default:
			out := slices.Sorted(slices.Values(p.To))
			key := strings.Join(out, "\x00")
			i, there := wayTo[key]
			if !there {
				i = len(outbound)
				wayTo[key], outbound = i, append(outbound, wayOut{to: out})
			}
			outbound[i].add(p, label, when)
		}

		if whom && accept && from == yes {
			var risky, unknown []rules.Service
			var plain openPorts
			var certain []somewhere
			// The destinations in a service are for IPv4.
			everywhere := rule.Paths[0].From.Everything() && rule.Paths[0].To.Everything()
			for _, s := range p.Services {
				all := services.of(s)
				o := all.to(everywhere)
				plain, certain = plain|all.ports, also(certain, o.somewhere)
				if len(o.risky) > 0 {
					risky = append(risky, rules.Service{Name: s, Shown: described(s, o.risky)})
				}
				if !o.sure {
					unknown = append(unknown, rules.Service{Name: s, Shown: checks.Name(s)})
				}
			}
			open, where, partly := rule.LetsIn(risky)
			if open != no {
				note := services.onlyFor(certain, plain) + when
				found(open, opensService, opensService.Found(object,
					"Policy "+label+" opens "+rules.Texts(risky)+" to the whole internet",
					fmt.Sprintf("Traffic from %s with source all is allowed to %s on %s.%s", strings.Join(checks.Names(p.From), ","), rules.Places(where), strings.Join(checks.Names(p.Services), ","), note)))
			}
			if open == yes && partly && !p.limited() { // a finding for IPv4, and nobody knows about IPv6, or the other way round
				limited[opensService] = append(limited[opensService], label)
			}
			// When LetsIn can't say which services these are, the policy already counts as unclear.
			unclearAnyway, _, _ := rule.LetsIn(nil)
			if open, _, _ := rule.LetsIn(unknown); open != no && unclearAnyway == no {
				unresolved = append(unresolved, label+" with "+rules.Texts(unknown))
			}
		}

		// Another finding about the same opening is worse, and enough.
		worse := slices.ContainsFunc(r.Findings[before:], func(f Finding) bool { return f.ID == allowsEverything.ID || f.ID == opensService.ID })
		if way := min(from, inside(p.To)); whom && accept && way != no && !p.againstAttacks && !worse {
			everywhere := rule.Paths[0].From.Everything() && rule.Paths[0].To.Everything()
			var sure, some, all []rules.Service
			for _, name := range p.Services {
				s := rules.Service{Name: name, Shown: checks.Name(name)}
				all = append(all, s)
				switch services.carries(name, everywhere, carries[everywhere]) {
				case yes:
					sure = append(sure, s)
				case cantTell:
					some = append(some, s)
				}
			}
			open, where, partly := rule.LetsIn(sure)
			maybe, _, _ := rule.LetsIn(append(some, sure...))
			anyway, _, half := rule.LetsIn(all) // without a look at what the services open
			group := p.ProfileGroup != ""
			left := p.missing([]string{"profile-type", "profile-group", "ips-sensor"}) && (len(p.SecurityProfiles) > 0 || p.NoProfileChosen)
			switch {
			case maybe == no: // nobody reaches a port of a server
			case way == yes && open == yes && !p.limited() && !group && !left && !p.missing(utmFields[:1]):
				if partly { // sure for IPv4, and nobody knows about IPv6, or the other way round
					limited[unprotected] = append(limited[unprotected], label)
				}
				add(unprotected, unprotected.Found(object,
					"Policy "+label+" lets the whole internet reach "+rules.Places(where)+" without IPS",
					fmt.Sprintf("Traffic from %s with source all is allowed to %s on %s. Neither IPS nor a web application firewall looks at it.%s",
						strings.Join(checks.Names(p.From), ","), rules.Places(where), strings.Join(checks.Names(p.Services), ","), when)), p.ID, "")
			default: // each reason that there is, and a missing utm-status is named above already
				if group {
					groups[unprotected] = append(groups[unprotected], label+" with "+checks.Name(p.ProfileGroup))
				}
				if left {
					lacks(unprotected, "security profiles of policy", label)
				}
				if way != yes {
					unclearIn = append(unclearIn, label)
				}
				if p.limited() || open == cantTell || anyway == cantTell || half {
					limited[unprotected] = append(limited[unprotected], label)
				}
				if open == no {
					unknownIn = append(unknownIn, label+" with "+rules.Texts(some))
				}
			}
		}

		// Without a profile, "Security events" logs nothing.
		none, unsent := "it has no security profile", p.missing(utmFields[:1]) || p.NoProfileChosen && p.missing(utmFields)
		if p.NoProfileChosen {
			none = "security profiles are switched on, but none is chosen"
		}
		if accept && p.Logging == "disable" {
			add(noLogging, noLogging.Found(object,
				"Policy "+label+" does not log traffic",
				"Allowed traffic leaves no log entry, so it cannot be investigated later."+when), p.ID, "")
		} else if accept && p.Logging == "utm" && p.ProfileGroup != "" {
			groups[noLogging] = append(groups[noLogging], label+" with "+checks.Name(p.ProfileGroup))
		} else if accept && p.Logging == "utm" && !p.inspected() {
			if unsent {
				lacks(noLogging, "security profiles of policy", label)
			} else {
				add(noLogging, noLogging.Found(object,
					"Policy "+label+" does not log traffic",
					"It logs security events only, and those come from security profiles, but "+none+". So allowed traffic leaves no log entry."+when), p.ID, "")
			}
		}

		if !p.missing(neededFields[notInspected]) && accept && to == yes && from == no {
			switch {
			case !p.inspected() && unsent:
				lacks(notInspected, "security profiles of policy", label)
			case !p.inspected():
				detail := "No antivirus, web filter, IPS or application control profile is applied"
				if p.NoProfileChosen {
					detail += ": " + none
				}
				add(notInspected, notInspected.Found(object, "Internet traffic in policy "+label+" is not inspected", detail+"."+when), p.ID, "")
			case p.ProfileGroup != "":
				groups[notInspected] = append(groups[notInspected], label+" with "+checks.Name(p.ProfileGroup))
			case p.readable():
				// Nothing to decrypt.
			case slices.Contains(p.NotSent, "ssl-ssh-profile"):
				lacks(notInspected, "ssl-ssh-profile of policy", label)
			case p.SSLInspection == "" || p.SSLInspection == "no-inspection":
				add(notInspected, notInspected.Found(object,
					"Encrypted internet traffic in policy "+label+" is not inspected",
					"It has security profiles, but no SSL inspection. So they see nothing of encrypted traffic, such as HTTPS."+when), p.ID, "")
			case p.SSLInspection == "certificate-inspection":
				serverOnly = append(serverOnly, label)
			case p.SSLInspection != "deep-inspection": // the only one with this name that nobody can change
				unread = append(unread, label+" with "+checks.Name(p.SSLInspection))
			}
		}

		shadowed, clear := false, can(neverApplies, "policy", label, p.NotSent)
		var hiding []int // the places of earlier policies that may hide this one
		for k, earlier := range in.Policies[:i] {
			if !clear {
				break
			}
			if k%100 == 0 && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if over, _, _ := in.ending(earlier, now); over != "" {
				continue
			}
			if earlier.missing(neededFields[neverApplies]) {
				continue // it was named itself
			}
			switch rules.Hides(&forms[k], rule) {
			case no:
				continue
			case cantTell:
				hiding = append(hiding, k)
				continue
			}
			sev := neverApplies.Severity
			detail := fmt.Sprintf("Policy %s comes first and matches all traffic this policy would match, so this one never applies.", in.policyLabel(k))
			if earlier.Action != p.Action {
				sev = High
				detail += fmt.Sprintf(" The earlier policy has the opposite action (%s instead of %s).", actionName(earlier.Action), actionName(p.Action))
			}
			f := neverApplies.Found(object, "Policy "+label+" is hidden by an earlier policy", detail)
			f.Severity = sev
			add(neverApplies, f, p.ID, "")
			r.Findings[len(r.Findings)-1].hiddenBy = k + 1
			shadowed = true
			break
		}
		for _, k := range hiding {
			if !shadowed {
				mayHide[k] = true
			}
		}
		// A shadowed policy has no hits because of the shadow; say that once.
		if in.Hits != nil && !shadowed {
			h := hits[p.ID]
			// The counters go up when a new connection matches. A session that is still open is use too.
			open, unsaid := h.ActiveSessions != nil && *h.ActiveSessions > 0, ""
			if h.ActiveSessions == nil {
				unsaid = " The FortiGate did not say whether a session is still open."
			}
			switch {
			case !can(neverUsed, "policy", label, p.NotSent): // without its number, no counter is its own
				can(longUnused, "policy", label, p.NotSent)
				r.HitCountersRead = false
			case h.HitCount == nil:
				uncounted = append(uncounted, label)
			case open:
			case *h.HitCount == 0 && oneWay && p.Action == "ipsec":
				oneWayUnused = append(oneWayUnused, label)
			case *h.HitCount == 0 && h.Bytes != nil && *h.Bytes > 0:
				onlyBytes = append(onlyBytes, label)
			case *h.HitCount == 0:
				add(neverUsed, neverUsed.Found(object,
					"Policy "+label+" has no hits",
					"No connection matched it since the counters were last reset (reboot or manual reset)."+unsaid+when), p.ID, "")
			case !can(longUnused, "policy", label, h.NotSent):
			case h.LastUsed == nil || now.Sub(*h.LastUsed) <= stale:
			case oneWay && p.Action == "ipsec":
				oneWayUnused = append(oneWayUnused, label)
			default:
				add(longUnused, longUnused.Found(object,
					"Policy "+label+" last matched a new connection on "+h.LastUsed.Format("2 Jan 2006"),
					fmt.Sprintf("No new connection matched it for %d days.%s%s", int(now.Sub(*h.LastUsed).Hours()/24), unsaid, when)), p.ID, "")
			}
		}

	}

	for _, zone := range slices.Sorted(maps.Keys(in.Zones)) {
		members := in.Zones[zone]
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			if zone == "" && nameless {
				lacks(c, "name of zone", "with "+strings.Join(checks.Names(members), ", "))
			} else if slices.Contains(members, "") && maybe[zone] {
				lacks(c, "name of a member of zone", checks.Name(zone))
			}
		}
	}
	var seemOutside, membersOutside []string // interfaces that look like a line to the internet, but have another role
	var accessUnread []string                // interfaces whose admin access the relay could not split into names
	for i, ifc := range in.Interfaces {
		label, unsent := checks.Name(ifc.Name), ""
		if slices.Contains(ifc.NotSent, "name") {
			label, unsent = fmt.Sprintf("at place %d of the list", i+1), "name of interface"
		} else if checks.TooLong(ifc.Name) { // so that two of them are not the same
			label += fmt.Sprintf(" at place %d of the list", i+1)
		}
		if sign := ifc.looksOutside(); sign != "" {
			if slices.Contains(in.Zones["virtual-wan-link"], ifc.Name) {
				membersOutside = append(membersOutside, label+" with "+sign)
			} else {
				seemOutside = append(seemOutside, label+" with "+sign)
			}
		}
		noRole := slices.Contains(ifc.NotSent, "role")
		if noRole {
			unsent = "role of interface"
			lacks(adminFromInternet, unsent, label)
		}
		if unsent != "" && (noRole || ifc.Role == "wan") { // it may be the one to the internet
			for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
				lacks(c, unsent, label)
			}
		}
		if ifc.Role != "wan" || !can(adminFromInternet, "interface", label, ifc.NotSent) {
			continue
		}
		if ifc.accessUnread {
			accessUnread = append(accessUnread, label)
		}
		for _, f := range []string{"allowaccess", "ip6-allowaccess", "secondaryip"} {
			if slices.Contains(ifc.NotSent, f) { // the others still count
				lacks(adminFromInternet, f+" of interface", label)
			}
		}
		var second []string
		for _, a := range ifc.SecondAddresses {
			second = append(second, a.AdminAccess...)
		}
		const overIPv6 = "over IPv6: "
		var bad []string
		sev := adminFromInternet.Severity
		for _, list := range []struct {
			where  string
			access []string
		}{{"", ifc.AdminAccess}, {overIPv6, ifc.AdminAccess6}, {"on a second address: ", second}} {
			var open []string
			for _, a := range list.access {
				if !slices.Contains(forAdmins, a) {
					continue
				}
				if a == "http" || a == "telnet" {
					sev = High
				}
				if !slices.Contains(open, a) {
					open = append(open, a)
				}
			}
			if open != nil {
				bad = append(bad, list.where+strings.Join(open, ", "))
			}
		}
		if len(bad) > 0 {
			detail := "The firewall's own management can be reached from the internet on this interface."
			six := slices.ContainsFunc(bad, func(b string) bool { return strings.HasPrefix(b, overIPv6) })
			if six && len(bad) == 1 {
				detail = "The firewall's own management can be reached from the internet as soon as this interface has an IPv6 address."
			} else if six {
				detail += " Over IPv6 that is so as soon as it has an IPv6 address."
			}
			f := adminFromInternet.Found("interface "+label, "Admin access on internet interface "+label+": "+strings.Join(bad, "; "), detail)
			f.Severity = sev
			add(adminFromInternet, f, 0, checks.Field(ifc.Name))
		}
	}

	for _, w := range outbound {
		f := w.finding()
		r.Findings = append(r.Findings, f)
	}
	if f, found := r.passwords(in.PasswordPolicy, in.PasswordsUnread); found {
		add(noPasswordRules, f, 0, "")
	}

	sort.SliceStable(r.Findings, func(a, b int) bool {
		return slices.Index(checks.Severities, r.Findings[a].Severity) < slices.Index(checks.Severities, r.Findings[b].Severity)
	})
	for _, s := range checks.Severities {
		r.Counts[string(s)] = 0
	}
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByRule[f.Rule]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f Finding) string { return f.ID })
	what := "Read-only review: nothing on the FortiGate was changed."
	if in.FromBackup {
		what = "Review of a backup file: it shows the settings when the backup was saved, and not how they are used. The FortiGate itself was not asked."
	}
	r.Notes = append([]string{
		what,
		"Shadow checks compare object names, \"all\" and \"ALL\"; overlaps between different address objects are not checked.",
		"Interfaces count as internet-facing when their role is WAN or they are the SD-WAN zone virtual-wan-link.",
	}, r.Notes...)
	if r.Admins = in.Admins; in.FromBackup && r.Admins == nil {
		r.Notes = append(r.Notes, "The backup says nothing about the admins of the FortiGate. That is normal for the backup of a single VDOM, because they belong to the whole FortiGate.")
	}
	if len(zones) > 0 {
		slices.Sort(zones)
		r.Notes = append(r.Notes, "Zones with such an interface count too: "+strings.Join(checks.Names(zones), ", ")+".")
	}
	noPolicies := "The FortiGate sent no policies at all"
	if in.FromBackup {
		noPolicies = "The backup holds no policies"
	}
	if len(in.Policies) == 0 {
		r.gap(noPolicies+".", slices.DeleteFunc(slices.Clone(Checks.Checks), func(c *checks.Check) bool { return slices.Contains(ofDevice, c) })...)
	}
	if in.ZonesUnread != nil || in.SDWANUnread != nil {
		which := unreadZones(in.ZonesUnread, in.SDWANUnread)
		if !noRole { // then these checks are not done at all, which is said below
			r.gap("The "+which+" could not be read. Policies that name one are not covered.", allowsAllOutbound, opensService, notInspected, unprotected)
		}
		r.Notes = append(r.Notes, "The "+which+" could not be read. If a policy names one with an interface to the internet, findings about it can be missing, "+
			"and an outbound policy that allows everything can be rated too high. The reason: "+zonesReason(in.ZonesUnread, in.SDWANUnread)+".")
	}
	if in.AddressesUnread != nil || in.Addresses6Unread != nil {
		which, reason := unreadAddresses(in.AddressesUnread, in.Addresses6Unread)
		gap := "The " + which + " could not be read. Not judged: whether one with another name than \"all\" holds the whole internet."
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
			r.alsoGap(gap, c)
		}
		if len(in.Policies) > 1 {
			r.alsoGap(gap+" A policy that names such a one can hide later ones.", neverApplies)
		}
		r.Notes = append(r.Notes, "The "+which+" could not be read. The reason: "+reason+".")
	}
	if v4.stopped || v6.stopped {
		const why = "There are too many names in the address groups to look at all of them. Not judged: whether every group holds the whole internet."
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
			r.alsoGap(why, c)
		}
		if len(in.Policies) > 1 {
			r.alsoGap(why+" A policy that names such a one can hide later ones.", neverApplies)
		}
		r.Notes = append(r.Notes, "There are too many names in the address groups to look at all of them. The review did not look into all of them, and `not_checked` names the policies that it can't judge because of that.")
	}
	if others := decidedElsewhere; others.names != nil {
		some := checks.Names(others.names)
		if others.more {
			some = append(some, "and others")
		}
		r.Notes = append(r.Notes, "Policies let these sources in: "+strings.Join(some, ", ")+". Which addresses they hold is decided outside of the address objects, such as in a list from the internet or of a country. The review took each for a few addresses.")
	}
	if in.ServicesUnread != nil {
		r.Notes = append(r.Notes, "The services could not be read, so of those open to the internet the review recognizes only some of FortiOS's own risky ones by name, such as RDP and SSH. The reason: "+in.ServicesUnread.Error()+".")
	}
	if in.SchedulesUnread != nil {
		r.Notes = append(r.Notes, "The schedules could not be read completely. A policy with a schedule that the relay doesn't know can be over, so the review doesn't judge it. The reason: "+in.SchedulesUnread.Error()+".")
	}
	if len(endless) > 0 {
		r.alsoGap("Not judged: whether "+these("policy", endless)+" ran out. The relay could not read clearly when the schedule or the policy ends.", switchedOff)
	}
	switch {
	case in.FromBackup:
		r.gap("A backup file has no hit counters.", neverUsed, longUnused)
	case in.Hits == nil:
		r.gap("The hit counters could not be read.", neverUsed, longUnused)
		note := "Hit counters could not be read completely, so unused policies were not checked."
		if in.HitsUnread != nil {
			note += " The reason: " + in.HitsUnread.Error() + "."
		}
		r.Notes = append(r.Notes, note)
	case uncounted != nil:
		r.HitCountersRead = false
		which := these("policy", uncounted)
		if len(uncounted) > 5 {
			which = fmt.Sprintf("%d policies", len(uncounted))
		}
		why := "The FortiGate sent no hit counter for " + which
		if numberless > 0 {
			why = fmt.Sprintf("The FortiGate sent hit counters without policyid: %d. So there is none for %s", numberless, which)
		}
		r.gap(why+".", neverUsed, longUnused)
		r.Notes = append(r.Notes, why+", so these were not checked for use.")
	}
	if unscheduled != nil {
		for _, c := range Checks.Checks {
			if !slices.Contains(ofDevice, c) {
				r.alsoGap("Not judged: "+these("policy", unscheduled)+". The relay could not read the schedule, so nobody can tell whether it is over.", c)
			}
		}
	}
	if len(oneWayUnused) > 0 {
		for _, c := range []*checks.Check{neverUsed, longUnused} {
			r.alsoGap("Not judged: whether "+these("policy", oneWayUnused)+" with the action IPsec is still used. Before FortiOS 7.2.9, 7.4.5 and 7.6.1, the FortiGate does not count traffic that comes in through such a VPN.", c)
		}
	}
	if len(onlyBytes) > 0 {
		for _, c := range []*checks.Check{neverUsed, longUnused} {
			r.alsoGap("Not judged: whether "+these("policy", onlyBytes)+" is still used. The FortiGate counted traffic, but no new connection.", c)
		}
	}
	if len(in.Policies) == 0 {
		note := noPolicies + ", so there was nothing to review."
		if !in.FromBackup {
			note += " If it has some, check what the API profile may read."
		}
		r.Notes = append(r.Notes, note)
	}
	if noRole {
		why, admin, step := "No interface has the role WAN", "It did not check admin access from the internet. ", "Set the role of the interfaces that face the internet to WAN on the FortiGate and run the review again."
		switch {
		case in.InterfacesUnread:
			why, step = "The API admin's profile may not read the interfaces", "Give it read access to Network under System > Admin Profiles and run the review again."
		case len(in.Interfaces) == 0:
			why, step = "The FortiGate sent no interfaces at all", "Check what the API profile may read and run the review again."
		case unsure:
			why, admin, step = "The FortiGate left out roles or names of interfaces, and no other one has the role WAN", "", "Look the roles up on the FortiGate."
		}
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			r.alsoGap(why+".", c)
		}
		if admin != "" { // else each interface without a role is named below
			r.gap(why+".", adminFromInternet)
		}
		r.Notes = append(r.Notes, why+", so the review doesn't know which ones face the internet. "+admin+
			"Findings about services open to the internet and about internet traffic that is not inspected can be missing, "+
			"and an outbound policy that allows everything can be rated too high. "+step)
	}
	if unknownServices { // after the reasons why a check was not done at all
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound} {
			r.alsoGap("Not judged: whether services with other names than `ALL` open every port in a policy. The services could not be read.", c)
		}
	}
	for _, c := range Checks.Checks {
		var all []string
		for _, what := range slices.Sorted(maps.Keys(left[c])) {
			all = append(all, these(what, left[c][what]))
		}
		if all != nil {
			r.alsoGap("The FortiGate left out: "+strings.Join(all, "; ")+". Without it this can't be checked there.", c)
		}
	}
	const ask = ". A public address or PPPoE often means a line to the internet, but the role WAN is missing. If it is one, give the interface this role on the FortiGate and run the review again."
	if seemOutside != nil {
		for _, c := range []*checks.Check{allowsAllOutbound, opensService, notInspected, unprotected} {
			r.alsoGap("Not judged: "+these("interface", seemOutside)+ask, c)
		}
	}
	if all := append(seemOutside, membersOutside...); all != nil { // for this check the SD-WAN zone doesn't count
		r.alsoGap("Not judged: "+these("interface", all)+ask, adminFromInternet)
	}
	if len(accessUnread) > 0 {
		r.alsoGap("Not judged: "+these("interface", accessUnread)+". The list of admin access there is too long to read, or doesn't look like one. Look at it on the FortiGate.", adminFromInternet)
	}
	if unclear != nil {
		for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound} {
			r.alsoGap("Not judged: "+these("policy", unclear)+". Each allows everything, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads to the internet (FGT-002) or not (FGT-001).", c)
		}
	}
	if unclearOut != nil {
		r.alsoGap("Not judged: "+these("policy", unclearOut)+". Each allows every port to every destination, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads to the internet.", allowsAllOutbound)
	}
	for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService, unprotected} {
		if l := limited[c]; l != nil {
			r.alsoGap("Not judged: "+these("policy", l)+". How open it is depends on more than the names in its lists: see users, negated, internet services and other_limits in the list of policies, and the address objects.", c)
		}
	}
	if len(mayHide) > 0 {
		var l []string
		for _, k := range slices.Sorted(maps.Keys(mayHide)) {
			l = append(l, in.policyLabel(k))
		}
		hide := " hides"
		if len(l) > 1 {
			hide = " hide"
		}
		r.alsoGap("Not judged: whether "+these("policy", l)+hide+" later ones. The names don't tell, or it may apply only under a further condition or until a date: see users, negated, internet services, other_limits and expires in the list of policies, and the address objects.", neverApplies)
	}
	if in.Hits != nil {
		r.Notes = append(r.Notes, "Hit counters start again after a reboot, so \"no hits\" is only meaningful on a device that has run for a while.")
	}
	if len(serverOnly) > 0 {
		r.Notes = append(r.Notes, "In "+these("policy", serverOnly)+" the security profiles see which server encrypted traffic goes to, but not what is inside. That is what certificate-inspection does. To look inside takes deep-inspection, and the FortiGate's certificate on every computer behind it.")
	}
	if l := groups[noLogging]; l != nil {
		r.alsoGap("Not judged: whether anything is logged in "+these("policy", l)+". Only security events are, and those come from the security profiles in the profile group. The relay does not read which ones are in there.", noLogging)
	}
	if l := groups[notInspected]; l != nil {
		r.alsoGap("Not judged: whether internet traffic is inspected in "+these("policy", l)+". The relay does not read which security profiles are in the profile group, and which one for encrypted traffic.", notInspected)
	}
	if l := groups[unprotected]; l != nil {
		r.alsoGap("Not judged: whether something protects the servers behind "+these("policy", l)+" against attacks. The relay does not read which security profiles are in the profile group.", unprotected)
	}
	if unclearIn != nil {
		r.alsoGap("Not judged: "+these("policy", unclearIn)+". No protection against attacks is chosen there, but the FortiGate left out the role of an interface, or the name of an interface or a zone. So nobody can tell whether it leads from the internet to a server.", unprotected)
	}
	if unknownIn != nil {
		why := "The relay cannot tell all that these services let through."
		if in.Services == nil {
			why = "The services could not be read."
		}
		r.alsoGap("Not judged: whether a server is open to the internet in "+these("policy", unknownIn)+". "+why, unprotected)
	}
	if len(unresolved) > 0 {
		why := "The relay cannot tell all that these services let through."
		if in.Services == nil {
			why = "The services could not be read."
		}
		r.alsoGap("Not judged: which ports are open to the internet in "+these("policy", unresolved)+". "+why, opensService)
	}
	if len(unread) > 0 {
		r.alsoGap("Not judged: whether encrypted traffic is inspected in "+these("policy", unread)+". The relay does not read what is set in there.", notInspected)
	}
	for i, f := range r.Findings {
		r.Findings[i].Object, r.Findings[i].Title, r.Findings[i].Detail = checks.Sentence(ctx, f.Object), checks.Sentence(ctx, f.Title), checks.Sentence(ctx, f.Detail)
	}
	for i, g := range r.NotChecked {
		r.NotChecked[i].Reason = checks.Sentence(ctx, g.Reason)
	}
	for i, n := range r.Notes {
		r.Notes[i] = checks.Sentence(ctx, n)
	}
	if err := ctx.Err(); err != nil { // sentences are missing then
		return nil, err
	}
	return r, nil
}

// unscheduled reports whether a policy has a schedule that could not be read.
func (in ReviewInput) unscheduled(p Policy) bool {
	_, read := in.ScheduleEnds[p.Schedule]
	return in.SchedulesUnread != nil && p.Schedule != "" && p.Schedule != "always" && !read
}

// ending says when a policy stops by itself: why it is over already, or when that will be, or that
// this is not clear.
func (in ReviewInput) ending(p Policy, now time.Time) (over, later string, unclear bool) {
	const day = "2 Jan 2006 15:04 UTC"
	unclear = p.missing([]string{"schedule", "policy-expiry"})
	if p.Schedule != "" && p.Schedule != "always" {
		end, ends := in.ScheduleEnds[p.Schedule]
		_, nameless := in.ScheduleEnds[""]
		later = " It applies only during its schedule, " + checks.Name(p.Schedule)
		switch {
		case ends && !end.IsZero() && end.Before(now):
			return "Its schedule " + checks.Name(p.Schedule) + " ended on " + end.Format(day) + ".", "", false
		case ends && !end.IsZero():
			later += ", which ends on " + end.Format(day)
		case ends || nameless:
			unclear = true
		}
		later += "."
	}
	switch {
	case p.Expires == "":
	case p.ends.IsZero():
		unclear = true
	case p.ends.Before(now):
		return "Its end date was " + p.ends.Format(day) + ".", "", false
	default:
		later += " Its end date is " + p.ends.Format(day) + "."
	}
	return "", later, unclear
}

// whomFields say who may go where with a policy.
var whomFields = slices.Concat(policyLists, matchFields, LimitFields(""))

// utmFields say whether a policy has a security profile.
var utmFields = append([]string{"utm-status", "profile-type", "profile-group"}, profileFields[:4]...)

// neverEncrypted are services of FortiOS whose traffic is always readable.
var neverEncrypted = map[string]bool{"HTTP": true, "DNS": true, "PING": true, "ALL_ICMP": true, "TRACEROUTE": true, "NTP": true, "SYSLOG": true, "FTP": true, "TFTP": true, "TELNET": true, "DHCP": true}

// readable reports whether the policy lets only services through that are never encrypted. An internet
// service as the destination has ports of its own, which nobody knows here.
func (p Policy) readable() bool {
	return len(p.InternetServices)+len(p.to6) == 0 && len(p.Services) > 0 && !p.negates("service") &&
		!slices.ContainsFunc(p.Services, func(n string) bool { return !neverEncrypted[n] })
}

// neededFields are the fields without which a check would guess.
var neededFields = map[*checks.Check][]string{
	allowsEverything: whomFields, allowsAllOutbound: whomFields, opensService: whomFields,
	unprotected:       append(slices.Clone(whomFields), "utm-status"),
	noLogging:         {"action", "logtraffic"},
	notInspected:      {"action", "srcintf", "dstintf", "utm-status"},
	neverApplies:      neededFor[rules.WhatComesFirst],
	switchedOff:       neededFor[rules.WhetherOn],
	neverUsed:         {"policyid"},
	longUnused:        {"policyid", "last_used"},
	adminFromInternet: {"role"}, // each list of admin access is looked at on its own
}

func (p Policy) missing(fields []string) bool { return p.firstMissing(fields) != "" }

// firstMissing is the first of the fields that the FortiGate left out.
func (p Policy) firstMissing(fields []string) string {
	for _, f := range p.NotSent {
		if slices.Contains(fields, f) {
			return f
		}
	}
	return ""
}

// these names all of the policies or interfaces, and policies only by their numbers when there
// are many. what ends with one of the two words.
func these(what string, labels []string) string {
	if len(labels) > 1 {
		if s, ok := strings.CutSuffix(what, "policy"); ok {
			what = s + "policie"
		}
		what += "s"
	}
	if len(labels) <= 5 {
		return what + " " + strings.Join(labels, ", ")
	}
	var numbers []string
	for _, l := range labels {
		rest := checks.NoNames(l)
		n, _, _ := strings.Cut(rest, " with") // a label can say what the policy has: "1 (Out) with office"
		if strings.HasPrefix(rest, "with ") { // an interface has nothing but its name
			n = strings.TrimSuffix(l, " "+rest)
		}
		numbers = append(numbers, cmp.Or(strings.TrimSpace(n), l))
	}
	return what + " " + strings.Join(numbers, ", ")
}

// wayOut is where policies lead that allow every port to the internet for some sources, not all.
// There can be one for each network, so the review reports them together.
type wayOut struct {
	to     []string // the interfaces
	ids    []int    // the numbers of the policies, without those that the FortiGate left out
	labels []string // the first five policies
	count  int
	notes  string
}

func (w *wayOut) add(p Policy, label, when string) {
	w.count++
	if !slices.Contains(p.NotSent, "policyid") {
		w.ids = append(w.ids, p.ID)
	}
	if len(w.labels) < 5 {
		w.labels = append(w.labels, label)
		if when != "" {
			w.notes += " Policy " + label + ":" + when
		}
	}
}

func (w *wayOut) finding() Finding {
	names := checks.Names(w.to)
	object, to := "policies to "+strings.Join(names, ","), strings.Join(names, ",")
	if more := len(names) - 3; more > 0 {
		to = fmt.Sprintf("%s and %d more", strings.Join(names[:3], ","), more)
	}
	if len(w.to) == 1 && w.to[0] == "any" {
		to = "any interface"
	}
	title, list := fmt.Sprintf("%d policies for certain sources allow every port to the internet through ", w.count), "They are policies "
	if w.count == 1 {
		title, list = "One policy for certain sources allows every port to the internet through ", "It is policy "
	}
	list += strings.Join(w.labels, ", ")
	if more := w.count - len(w.labels); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	list += "."
	if n := w.count - len(w.ids); n > 0 {
		list += fmt.Sprintf(" The FortiGate left out the numbers of %d.", n)
	}
	c := allowsAllOutbound
	return Finding{Finding: c.Found(object, title+to,
		"Destination all, and every service or at least every TCP and UDP port, but only for certain sources. "+list+w.notes),
		Rule: ruleNames[c.ID], Policies: w.ids, Recommendation: c.Fix, partly: len(w.ids) < w.count}
}

// policyLabel is the number and the name of the policy at this place.
func (in ReviewInput) policyLabel(i int) string {
	p := in.Policies[i]
	label := strconv.Itoa(p.ID)
	if slices.Contains(p.NotSent, "policyid") {
		label = fmt.Sprintf("at place %d of the list", i+1)
	}
	if p.Name != "" {
		label += " " + checks.Bracketed(p.Name)
	}
	return label
}

// inMarkdown is for a text that can hold something from the device. It stays on its line, and can
// neither hide what comes after it, nor hide an address behind other words, nor show a picture.
var inMarkdown = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\u2028", " ", "\u2029", " ", "<", "&lt;", "](", "]&#40;")

// Markdown renders the report for people, for the command-line review.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Firewall review: %s\n\n", inMarkdown.Replace(r.Device))
	switch {
	case r.Hostname != "":
		fmt.Fprintf(&b, "Device %s, firmware %s. ", inMarkdown.Replace(r.Hostname), inMarkdown.Replace(r.Firmware))
	case r.Firmware != "": // a backup of one VDOM may have no host name
		fmt.Fprintf(&b, "Firmware %s. ", inMarkdown.Replace(r.Firmware))
	}
	fmt.Fprintf(&b, "Generated %s. %d policies", r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.PoliciesReviewed)
	if r.PoliciesEnabled != nil {
		fmt.Fprintf(&b, ", %d enabled", *r.PoliciesEnabled)
	}
	b.WriteString(".\n\n")
	if r.VersionNote != "" {
		fmt.Fprintf(&b, "**Read this first:** %s\n\n", r.VersionNote)
	}
	fmt.Fprintf(&b, "| High | Medium | Low | Info |\n|---|---|---|---|\n| %d | %d | %d | %d |\n\n", r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])
	if len(r.Findings) == 0 {
		b.WriteString("No findings.")
		if len(r.NotChecked) > 0 {
			b.WriteString(" But some checks could not be done, see below.")
		}
		b.WriteString("\n\n")
	}
	reasons := map[string]string{}
	for _, c := range r.Checks {
		reasons[c.ID] = c.Reason
	}
	for _, f := range r.Findings {
		detail := inMarkdown.Replace(f.Detail)
		if len(f.Policies) > 5 { // the detail names only the first ones
			detail += "\n\nAll of them: " + strings.Trim(strings.ReplaceAll(fmt.Sprint(f.Policies), " ", ", "), "[]") + "."
		}
		fmt.Fprintf(&b, "## [%s] %s (%s)\n\n%s\n\nWhy it matters: %s\n\nWhat to do: %s\n\n",
			strings.ToUpper(string(f.Severity)), inMarkdown.Replace(f.Title), f.ID, detail, reasons[f.ID], f.Recommendation)
	}
	if r.Admins != nil {
		r.Admins.markdown(&b)
	}
	if len(r.NotChecked) > 0 {
		b.WriteString("## Not checked, or not completely\n\n")
		for _, g := range r.NotChecked {
			fmt.Fprintf(&b, "- %s (%s): %s\n", g.Title, g.ID, inMarkdown.Replace(g.Reason))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", inMarkdown.Replace(n))
	}
	return b.String()
}

// unreadAddresses says which address objects could not be read, and why. Those for IPv4 and those for IPv6 are asked
// for separately, so there can be two reasons. The same one is said once.
func unreadAddresses(four, six error) (which, reason string) {
	switch {
	case six == nil:
		return "address objects for IPv4", four.Error()
	case four == nil:
		return "address objects for IPv6", six.Error()
	case strings.NewReplacer(PathAddresses6, PathAddresses, PathAddrGroups6, PathAddrGroups).Replace(six.Error()) == four.Error():
		return "address objects", four.Error()
	}
	return "address objects", four.Error() + ". The reason for those for IPv6: " + six.Error()
}

// zonesReason says why the zones could not be read. Those of SD-WAN are asked for separately, so
// there can be two reasons. The same one is said once.
func zonesReason(zones, sdwan error) string {
	if zones == nil || sdwan == nil {
		return cmp.Or(zones, sdwan).Error()
	}
	if strings.ReplaceAll(sdwan.Error(), PathSDWAN, PathZones) == zones.Error() {
		return zones.Error()
	}
	return zones.Error() + ". The reason for those of SD-WAN: " + sdwan.Error()
}

// actionName is the action of a policy for a text. In a damaged backup file anything can stand there.
func actionName(action string) string {
	if slices.Contains([]string{"accept", "deny", "ipsec"}, action) {
		return action
	}
	return "another one"
}
