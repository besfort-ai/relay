// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/rules"
)

var forwardWords = rules.Words{Rule: "port forward", Everybody: "source any"}

// forwards looks for a port forward that lets everybody on the internet reach a risky service, without a rule that
// somebody made. When it needs such a rule, that rule is judged itself.
func (r *Report) forwards(ctx context.Context, all []NATRule, made []Rule, networks []Network, aliases []Alias) error {
	// Its own rule comes after all that somebody made, so one of those can stop it.
	list := slices.DeleteFunc(slices.Clone(made), func(rule Rule) bool { return rule.Automatic })
	before := len(list)
	ports := &translator{aliases: map[string]*Alias{}}
	for i := range aliases {
		ports.aliases[aliases[i].Name] = &aliases[i]
	}
	var used []*NATRule    // those in list, after the rules that somebody made
	last := map[int]bool{} // the places in list of the port forwards with a rule of their own
	for i := range all {
		f := &all[i]
		onlyRule := f.Inside == "" && f.LetsIn == ownRule // it forwards nothing, and its rule opens the address outside
		if !f.Enabled || f.LetsIn == "" || f.LetsIn == manual || f.NotApplied && !onlyRule {
			continue
		}
		one := Rule{
			Place: f.Place, Description: f.Description, Enabled: true, Action: "pass", Quick: true, Interfaces: f.Interfaces, Direction: "in", IPVersion: cmp.Or(f.IPVersion, "4 and 6"), Protocol: f.Protocol,
			Sources: f.Sources, NotSources: f.NotSources, SourcePort: f.SourcePort, Destinations: []string{f.Inside}, DestinationPort: f.reached(), Log: true,
		}
		if onlyRule {
			one.Destinations, one.NotDestinations, one.DestinationPort = f.Outside, f.NotOutside, f.OutsidePorts
		} else if f.InsidePorts != f.OutsidePorts && ports.manyPorts(f.InsidePorts) {
			one.OtherLimits = append(one.OtherLimits, "only the first port of an alias")
		}
		if f.Tagged != "" {
			one.OtherLimits = append(one.OtherLimits, "tagged")
		}
		if f.LetsIn == notKnown {
			one.OtherLimits = append(one.OtherLimits, notKnown)
		}
		last[len(list)] = f.LetsIn == ownRule
		list, used = append(list, one), append(used, f)
	}
	translated, from, _ := translate(list, networks, aliases)
	var common []rules.Rule // only the port forwards that one rule alone doesn't stop
	var places []int        // where they stand in list
	for i, rule := range translated {
		if from[i] < before {
			continue
		}
		if last[from[i]] {
			stopped := stops(translated[:i], &rule)
			if stopped == rules.Yes {
				continue
			}
			rule.Limited = rule.Limited || stopped == rules.CantTell
		}
		common, places = append(common, rule), append(places, from[i])
	}
	result, err := rules.Look(ctx, common, rules.Options{Checks: rules.Checks{OpensService: checkForward}, Words: forwardWords})
	if err != nil {
		return err
	}
	for _, f := range result.Findings {
		if place := places[f.Place]; r.looker != nil {
			r.looker.aboutForward(&f.Finding, used[place-before], &list[place])
		}
		r.Findings = append(r.Findings, f.Finding)
	}
	named := func(labels []string) string { return several("port forward", labels) }
	if limited := result.Limited[checkForward]; len(limited) > 0 {
		r.gap("Not judged: "+named(limited)+". How open it is depends on more than the relay knows: on a list from the internet, a very large or negated list, a tag, a port of the sender, the first port of an alias, on a rule before it that can stop it, or on whether OPNsense lets the traffic in without a rule.", checkForward)
	}
	if len(result.Unresolved) > 0 {
		r.gap("Not judged: which ports are open to the internet in "+named(result.Unresolved)+noPorts, checkForward)
	}
	if side, _ := maybeInternet(common, result, nil); len(side) > 0 {
		r.gap("Not judged: "+named(side)+noSide, checkForward)
	}
	return nil
}

// manyPorts reports whether an alias can hold more than one port, also through the aliases in it.
func (t *translator) manyPorts(port string) bool {
	s := t.holdPorts("TCP " + port)
	return t.aliases[port] != nil && (len(s.ranges) != 1 || s.ranges[0][0] != s.ranges[0][1] || !s.exact)
}

// stops says whether one of the earlier rules keeps out all that this one would let in.
func stops(earlier []rules.Rule, rule *rules.Rule) rules.Answer {
	answer := rules.No
	for i := range earlier {
		switch hides := rules.Hides(&earlier[i], rule); {
		case hides == rules.Yes && earlier[i].Stops:
			return rules.Yes
		case hides == rules.Yes:
			return answer // it lets the traffic in itself
		case hides == rules.CantTell && earlier[i].Stops:
			answer = rules.CantTell
		}
	}
	return answer
}

// reached is the port that somebody reaches inside. When a range is forwarded, inside_ports is only the first one.
// That goes for a range that is written out: all ports of an alias outside go to the one port inside.
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/ForwardRule.php
// OPNsense takes "any" there for the port that was asked for.
func (r *NATRule) reached() string {
	if r.InsidePorts == "" || r.InsidePorts == "any" {
		return r.OutsidePorts
	}
	if !strings.ContainsAny(r.OutsidePorts, ":-") {
		return r.InsidePorts
	}
	from, to, ok := portRange(r.OutsidePorts)
	first, _, one := portRange(r.InsidePorts)
	if !ok || !one {
		return r.InsidePorts
	}
	return fmt.Sprintf("%d-%d", first, min(first+to-from, 65535))
}
