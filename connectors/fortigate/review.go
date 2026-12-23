// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/checks"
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
	Interface      string `json:"interface,omitempty"`
	Recommendation string `json:"recommendation"`
}

// Report is the result of review_policies. The relay computes it; the model
// only explains it, so small and local models give the same answer.
type Report struct {
	Device           string         `json:"device"`
	Hostname         string         `json:"hostname,omitempty"`
	Firmware         string         `json:"firmware,omitempty"`
	GeneratedAt      time.Time      `json:"generated_at"`
	PoliciesReviewed int            `json:"policies_reviewed"`
	PoliciesEnabled  int            `json:"policies_enabled"`
	HitCountersRead  bool           `json:"hit_counters_read"` // for every policy that needs one
	Counts           map[string]int `json:"counts"`
	CountsByRule     map[string]int `json:"counts_by_rule"`
	// NotChecked are the checks that could not be done, or not completely.
	NotChecked []Gap     `json:"not_checked"`
	Findings   []Finding `json:"findings"`
	// Checks says once for every kind of finding why it matters and how to fix it.
	Checks []*checks.Check `json:"checks"`
	Notes  []string        `json:"notes"`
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
	return &ReviewPage{Report: &part, Total: p.Total, Offset: p.Offset, More: p.More}, nil
}

// ReviewInput is everything the review looks at.
type ReviewInput struct {
	Device     string
	Status     *SystemStatus
	Policies   []Policy
	Hits       []PolicyHits // nil when the counters could not be read
	Interfaces []Interface
	// InterfacesUnread is true when the key may not read them.
	InterfacesUnread bool
	Zones            map[string][]string // the interfaces in each zone
	// ZonesUnread and SDWANUnread are true when the zones, or those of SD-WAN, could not be read.
	ZonesUnread, SDWANUnread bool
	Now                      time.Time
	// StaleAfter: a policy unused for longer than this is reported. Zero means 90 days.
	StaleAfter time.Duration
}

// Ports and service names that should never be open to the whole internet.
var riskyInbound = map[string]bool{
	"ALL": true, "RDP": true, "SMB": true, "SAMBA": true, "TELNET": true, "FTP": true,
	"SNMP": true, "MS-SQL": true, "MYSQL": true, "VNC": true, "SSH": true, "LDAP": true,
	"NetBIOS": true, "NETBIOS": true, "WINS": true, "TFTP": true, "ALL_TCP": true, "ALL_UDP": true,
}

// Review runs the read-only firewall review. It never talks to the device.
func Review(in ReviewInput) *Report {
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
		r.Hostname = in.Status.Hostname
		r.Firmware = in.Status.Firmware
	}

	wan := map[string]bool{"virtual-wan-link": true}
	for _, ifc := range in.Interfaces {
		if ifc.Role == "wan" {
			wan[ifc.Name] = true
		}
	}
	noRole := len(wan) == 1 // only the SD-WAN zone is known
	var outside []string    // zones with an interface to the internet
	for zone, members := range in.Zones {
		if !wan[zone] && slices.ContainsFunc(members, func(name string) bool { return wan[name] }) {
			outside = append(outside, zone)
		}
	}
	for _, zone := range outside {
		wan[zone] = true
	}
	isWAN := func(intfs []string) bool {
		for _, n := range intfs {
			if wan[n] || (n == "any" && len(wan) > 1) {
				return true
			}
		}
		return false
	}

	hits := map[int]PolicyHits{}
	for _, h := range in.Hits {
		hits[h.ID] = h
	}

	uncounted := 0                          // policies whose use can't be judged
	limited := map[*checks.Check][]string{} // policies that would be found without their other limits

	add := func(c *checks.Check, f checks.Finding, policy int, ifc string) {
		r.Findings = append(r.Findings, Finding{Finding: f, Rule: ruleNames[c.ID], PolicyID: policy, Interface: ifc, Recommendation: c.Fix})
	}

	for i, p := range in.Policies {
		label := policyLabel(p)
		object := "policy " + label
		if !p.Enabled {
			add(switchedOff, switchedOff.Found(object,
				"Disabled policy "+label,
				"The policy is switched off and matches no traffic."), p.ID, "")
			continue
		}
		r.PoliciesEnabled++
		accept := p.Action == "accept"

		// found reports the policy when it is open for sure, and names it when a further condition
		// limits what is open.
		found := func(open answer, c *checks.Check, f checks.Finding) {
			if open != yes || p.limited() {
				limited[c] = append(limited[c], label)
				return
			}
			add(c, f, p.ID, "")
		}
		if open := p.open(true); accept && open != no {
			c, title := allowsEverything, "Policy "+label+" allows everything"
			if isWAN(p.To) && !isWAN(p.From) {
				c, title = allowsAllOutbound, "Outbound policy "+label+" allows every service to the internet"
			}
			found(open, c, c.Found(object, title,
				fmt.Sprintf("Source all, destination all, service ALL, from %s to %s.", strings.Join(p.From, ","), strings.Join(p.To, ","))))
		}

		if open := p.open(false); accept && isWAN(p.From) && open != no {
			var risky []string
			for _, s := range p.Services {
				if riskyInbound[s] {
					risky = append(risky, s)
				}
			}
			others := p.ports(false).negated || p.ports(true).negated // it opens every service but its own
			if others {
				open = cantTell
			}
			if len(risky) > 0 || others {
				found(open, opensService, opensService.Found(object,
					"Policy "+label+" opens "+strings.Join(risky, ", ")+" to the whole internet",
					fmt.Sprintf("Traffic from %s with source all is allowed to %s on %s.", strings.Join(p.From, ","), strings.Join(append(p.Destinations, p.Destinations6...), ","), strings.Join(p.Services, ","))))
			}
		}

		if accept && p.Logging == "disable" {
			add(noLogging, noLogging.Found(object,
				"Policy "+label+" does not log traffic",
				"Allowed traffic leaves no log entry, so it cannot be investigated later."), p.ID, "")
		}

		if accept && isWAN(p.To) && !isWAN(p.From) && len(p.SecurityProfiles) == 0 {
			add(notInspected, notInspected.Found(object,
				"Internet traffic in policy "+label+" is not inspected",
				"No antivirus, web filter, IPS or application control profile is applied."), p.ID, "")
		}

		shadowed := false
		var hiding []string // earlier policies that may hide this one
		for _, earlier := range in.Policies[:i] {
			switch hides(earlier, p) {
			case no:
				continue
			case cantTell:
				hiding = append(hiding, policyLabel(earlier))
				continue
			}
			sev := neverApplies.Severity
			detail := fmt.Sprintf("Policy %s comes first and matches all traffic this policy would match, so this one never applies.", policyLabel(earlier))
			if earlier.Action != p.Action {
				sev = High
				detail += fmt.Sprintf(" The earlier policy has the opposite action (%s instead of %s).", earlier.Action, p.Action)
			}
			f := neverApplies.Found(object, "Policy "+label+" is hidden by an earlier policy", detail)
			f.Severity = sev
			add(neverApplies, f, p.ID, "")
			shadowed = true
			break
		}
		for _, l := range hiding {
			if !shadowed && !slices.Contains(limited[neverApplies], l) {
				limited[neverApplies] = append(limited[neverApplies], l)
			}
		}
		// A shadowed policy has no hits because of the shadow; say that once.
		if in.Hits != nil && !shadowed {
			h := hits[p.ID]
			switch {
			case h.HitCount == nil:
				uncounted++
			case *h.HitCount == 0:
				add(neverUsed, neverUsed.Found(object,
					"Policy "+label+" has no hits",
					"No traffic matched it since the counters were last reset (reboot or manual reset)."), p.ID, "")
			case h.LastUsed != nil && now.Sub(*h.LastUsed) > stale:
				add(longUnused, longUnused.Found(object,
					"Policy "+label+" was last used "+h.LastUsed.Format("2 Jan 2006"),
					fmt.Sprintf("No traffic matched it for %d days.", int(now.Sub(*h.LastUsed).Hours()/24))), p.ID, "")
			}
		}

	}

	for _, ifc := range in.Interfaces {
		if ifc.Role != "wan" {
			continue
		}
		var bad []string
		sev := adminFromInternet.Severity
		for _, a := range ifc.AdminAccess {
			switch a {
			case "http", "telnet":
				bad = append(bad, a)
				sev = High
			case "https", "ssh", "snmp":
				bad = append(bad, a)
			}
		}
		if len(bad) > 0 {
			f := adminFromInternet.Found("interface "+ifc.Name,
				"Admin access on internet interface "+ifc.Name+": "+strings.Join(bad, ", "),
				"The firewall's own management can be reached from the internet on this interface.")
			f.Severity = sev
			add(adminFromInternet, f, 0, ifc.Name)
		}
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
	r.Notes = []string{
		"Read-only review: nothing on the FortiGate was changed.",
		"Shadow checks compare object names, \"all\" and \"ALL\"; overlaps between different address objects are not checked.",
		"Interfaces count as internet-facing when their role is WAN or they are the SD-WAN zone virtual-wan-link.",
	}
	if len(outside) > 0 {
		slices.Sort(outside)
		r.Notes = append(r.Notes, "Zones with such an interface count too: "+strings.Join(outside, ", ")+".")
	}
	if len(in.Policies) == 0 {
		r.gap("The FortiGate sent no policies at all.", slices.DeleteFunc(slices.Clone(Checks.Checks), func(c *checks.Check) bool { return c == adminFromInternet })...)
	}
	if in.ZonesUnread || in.SDWANUnread {
		which := "zones"
		if !in.ZonesUnread {
			which = "SD-WAN zones"
		} else if !in.SDWANUnread {
			which = "zones outside SD-WAN"
		}
		if !noRole { // then these checks are not done at all, which is said below
			r.gap("The "+which+" could not be read. Policies that name one are not covered.", allowsAllOutbound, opensService, notInspected)
		}
		r.Notes = append(r.Notes, "The "+which+" could not be read. If a policy names one with an interface to the internet, findings about it can be missing, "+
			"and an outbound policy that allows everything can be rated too high. Check that the API profile may read Network, and run the review again.")
	}
	switch {
	case in.Hits == nil:
		r.gap("The hit counters could not be read.", neverUsed, longUnused)
		r.Notes = append(r.Notes, "Hit counters could not be read completely, so unused policies were not checked.")
	case uncounted > 0:
		r.HitCountersRead = false
		r.gap(fmt.Sprintf("The FortiGate sent no hit counter for %d policies.", uncounted), neverUsed, longUnused)
		r.Notes = append(r.Notes, fmt.Sprintf("The FortiGate sent no hit counter for %d policies, so these were not checked for use.", uncounted))
	}
	if len(in.Policies) == 0 {
		r.Notes = append(r.Notes, "The FortiGate sent no policies at all, so there was nothing to review. If it has some, check what the API profile may read.")
	}
	if noRole {
		why, step := "No interface has the role WAN", "Set the role of the interfaces that face the internet to WAN on the FortiGate and run the review again."
		switch {
		case in.InterfacesUnread:
			why, step = "The API admin's profile may not read the interfaces", "Give it read access to Network under System > Admin Profiles and run the review again."
		case len(in.Interfaces) == 0:
			why, step = "The FortiGate sent no interfaces at all", "Check what the API profile may read and run the review again."
		}
		r.gap(why+".", allowsAllOutbound, opensService, notInspected, adminFromInternet)
		r.Notes = append(r.Notes, why+", so the review doesn't know which ones face the internet. It did not check admin access from the internet. "+
			"Findings about services open to the internet and about internet traffic that is not inspected can be missing, "+
			"and an outbound policy that allows everything can be rated too high. "+step)
	}
	for _, c := range []*checks.Check{allowsEverything, allowsAllOutbound, opensService} {
		if l := limited[c]; l != nil {
			r.alsoGap("Not judged: "+every(l)+". It would be a finding, but it applies only under a further condition: see users, negated and other_limits in the list of policies.", c)
		}
	}
	if l := limited[neverApplies]; l != nil {
		r.alsoGap("Not judged: whether "+every(l)+" hides later ones. The names don't tell, or it applies only under a further condition or until a date: see users, negated, internet services, other_limits and expires in the list of policies.", neverApplies)
	}
	if in.Hits != nil {
		r.Notes = append(r.Notes, "Hit counters start again after a reboot, so \"no hits\" is only meaningful on a device that has run for a while.")
	}
	return r
}

func policyLabel(p Policy) string {
	if p.Name != "" {
		return fmt.Sprintf("%d (%s)", p.ID, p.Name)
	}
	return fmt.Sprintf("%d", p.ID)
}

// every names all of the policies, and only by their numbers when there are many.
func every(labels []string) string {
	if len(labels) <= 5 {
		return "policy " + strings.Join(labels, ", policy ")
	}
	var numbers []string
	for _, l := range labels {
		n, _, _ := strings.Cut(l, " ")
		numbers = append(numbers, n)
	}
	return "policies " + strings.Join(numbers, ", ")
}

// Markdown renders the report for people, for the command-line review.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Firewall review: %s\n\n", r.Device)
	if r.Hostname != "" || r.Firmware != "" {
		fmt.Fprintf(&b, "Device %s, firmware %s. ", r.Hostname, r.Firmware)
	}
	fmt.Fprintf(&b, "Generated %s. %d policies, %d enabled.\n\n", r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.PoliciesReviewed, r.PoliciesEnabled)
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
		fmt.Fprintf(&b, "## [%s] %s (%s)\n\n%s\n\nWhy it matters: %s\n\nWhat to do: %s\n\n",
			strings.ToUpper(string(f.Severity)), f.Title, f.ID, f.Detail, reasons[f.ID], f.Recommendation)
	}
	if len(r.NotChecked) > 0 {
		b.WriteString("## Not checked, or not completely\n\n")
		for _, g := range r.NotChecked {
			fmt.Fprintf(&b, "- %s (%s): %s\n", g.Title, g.ID, g.Reason)
		}
		b.WriteString("\n")
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	return b.String()
}
