// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Severity of a review finding.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

var severityRank = map[Severity]int{High: 0, Medium: 1, Low: 2, Info: 3}

// Finding is one result of the firewall review.
type Finding struct {
	Rule           string   `json:"rule"`
	Severity       Severity `json:"severity"`
	PolicyID       int      `json:"policy_id,omitempty"`
	Interface      string   `json:"interface,omitempty"`
	Title          string   `json:"title"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation"`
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
	Findings         []Finding      `json:"findings"`
	Notes            []string       `json:"notes"`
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
	Now        time.Time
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

	uncounted := 0 // policies whose use can't be judged

	add := func(f Finding) { r.Findings = append(r.Findings, f) }

	for i, p := range in.Policies {
		label := policyLabel(p)
		if !p.Enabled {
			add(Finding{Rule: "disabled_policy", Severity: Info, PolicyID: p.ID,
				Title:          "Disabled policy " + label,
				Detail:         "The policy is switched off and matches no traffic.",
				Recommendation: "Delete it if nobody needs it, or note in its comment why it is kept."})
			continue
		}
		r.PoliciesEnabled++
		accept := p.Action == "accept"

		if accept && !p.Negated && len(p.Users) == 0 && len(p.InternetServices) == 0 &&
			hasAny(p.Sources, p.Sources6) && hasAny(p.Destinations, p.Destinations6) && slices.Contains(p.Services, "ALL") {
			f := Finding{Rule: "any_any_accept", Severity: High, PolicyID: p.ID,
				Title:          "Policy " + label + " allows everything",
				Detail:         fmt.Sprintf("Source all, destination all, service ALL, from %s to %s.", strings.Join(p.From, ","), strings.Join(p.To, ",")),
				Recommendation: "Limit it to the sources, destinations and services that are really needed."}
			if isWAN(p.To) && !isWAN(p.From) {
				// Outbound "allow all" is common in small offices; still worth tightening.
				f.Severity = Medium
				f.Title = "Outbound policy " + label + " allows every service to the internet"
				f.Recommendation = "Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on."
			}
			add(f)
		}

		if accept && isWAN(p.From) && !p.Negated && len(p.Users) == 0 && hasAny(p.Sources, p.Sources6) {
			var risky []string
			for _, s := range p.Services {
				if riskyInbound[s] {
					risky = append(risky, s)
				}
			}
			if len(risky) > 0 {
				add(Finding{Rule: "internet_exposed_service", Severity: High, PolicyID: p.ID,
					Title:          "Policy " + label + " opens " + strings.Join(risky, ", ") + " to the whole internet",
					Detail:         fmt.Sprintf("Traffic from %s with source all is allowed to %s on %s.", strings.Join(p.From, ","), strings.Join(append(p.Destinations, p.Destinations6...), ","), strings.Join(p.Services, ",")),
					Recommendation: "Put these services behind the VPN, or restrict the source to known addresses."})
			}
		}

		if accept && p.Logging == "disable" {
			add(Finding{Rule: "logging_off", Severity: Medium, PolicyID: p.ID,
				Title:          "Policy " + label + " does not log traffic",
				Detail:         "Allowed traffic leaves no log entry, so it cannot be investigated later.",
				Recommendation: "Set Log allowed traffic to Security events or All sessions."})
		}

		if accept && isWAN(p.To) && !isWAN(p.From) && len(p.SecurityProfiles) == 0 {
			add(Finding{Rule: "no_security_profiles", Severity: Low, PolicyID: p.ID,
				Title:          "Internet traffic in policy " + label + " is not inspected",
				Detail:         "No antivirus, web filter, IPS or application control profile is applied.",
				Recommendation: "Apply at least IPS and web filtering if the license includes them."})
		}

		shadowed := false
		for _, earlier := range in.Policies[:i] {
			if covers(earlier, p) {
				sev := Medium
				detail := fmt.Sprintf("Policy %s comes first and matches all traffic this policy would match, so this one never applies.", policyLabel(earlier))
				if earlier.Action != p.Action {
					sev = High
					detail += fmt.Sprintf(" The earlier policy has the opposite action (%s instead of %s).", earlier.Action, p.Action)
				}
				add(Finding{Rule: "shadowed_policy", Severity: sev, PolicyID: p.ID,
					Title:          "Policy " + label + " is hidden by an earlier policy",
					Detail:         detail,
					Recommendation: "Move it above the earlier policy, narrow the earlier one, or delete it."})
				shadowed = true
				break
			}
		}
		// A shadowed policy has no hits because of the shadow; say that once.
		if in.Hits != nil && !shadowed {
			h := hits[p.ID]
			switch {
			case h.HitCount == nil:
				uncounted++
			case *h.HitCount == 0:
				add(Finding{Rule: "unused_policy", Severity: Low, PolicyID: p.ID,
					Title:          "Policy " + label + " has no hits",
					Detail:         "No traffic matched it since the counters were last reset (reboot or manual reset).",
					Recommendation: "Check whether it is still needed; disable it for a while before deleting."})
			case h.LastUsed != nil && now.Sub(*h.LastUsed) > stale:
				add(Finding{Rule: "stale_policy", Severity: Low, PolicyID: p.ID,
					Title:          "Policy " + label + " was last used " + h.LastUsed.Format("2 Jan 2006"),
					Detail:         fmt.Sprintf("No traffic matched it for %d days.", int(now.Sub(*h.LastUsed).Hours()/24)),
					Recommendation: "Check whether it is still needed."})
			}
		}

	}

	for _, ifc := range in.Interfaces {
		if ifc.Role != "wan" {
			continue
		}
		var bad []string
		sev := Medium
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
			add(Finding{Rule: "admin_access_on_wan", Severity: sev, Interface: ifc.Name,
				Title:          "Admin access on internet interface " + ifc.Name + ": " + strings.Join(bad, ", "),
				Detail:         "The firewall's own management can be reached from the internet on this interface.",
				Recommendation: "Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin."})
		}
	}

	sort.SliceStable(r.Findings, func(a, b int) bool {
		return severityRank[r.Findings[a].Severity] < severityRank[r.Findings[b].Severity]
	})
	for _, s := range []Severity{High, Medium, Low, Info} {
		r.Counts[string(s)] = 0
	}
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByRule[f.Rule]++
	}
	r.Notes = []string{
		"Read-only review: nothing on the FortiGate was changed.",
		"Shadow checks compare object names, \"all\" and \"ALL\"; overlaps between different address objects are not checked.",
		"Interfaces count as internet-facing when their role is WAN or they are the SD-WAN zone virtual-wan-link.",
	}
	switch {
	case in.Hits == nil:
		r.Notes = append(r.Notes, "Hit counters could not be read completely, so unused policies were not checked.")
	case uncounted > 0:
		r.HitCountersRead = false
		r.Notes = append(r.Notes, fmt.Sprintf("The FortiGate sent no hit counter for %d policies, so these were not checked for use.", uncounted))
	}
	if len(in.Policies) == 0 {
		r.Notes = append(r.Notes, "The FortiGate sent no policies at all, so there was nothing to review. If it has some, check what the API profile may read.")
	}
	// len(wan) is 1 when only the SD-WAN zone is known, see above.
	if len(wan) == 1 {
		why, step := "No interface has the role WAN", "Set the role of the interfaces that face the internet to WAN on the FortiGate and run the review again."
		if len(in.Interfaces) == 0 {
			why, step = "The FortiGate sent no interfaces at all", "Check what the API profile may read and run the review again."
		}
		r.Notes = append(r.Notes, why+", so the review doesn't know which ones face the internet. It did not check admin access from the internet. "+
			"Findings about services open to the internet and about internet traffic that is not inspected can be missing, "+
			"and an outbound policy that allows everything can be rated too high. "+step)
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

// hasAny reports whether the address lists of a policy are "all" in every
// address family it uses.
func hasAny(v4, v6 []string) bool {
	if len(v4) == 0 && len(v6) == 0 {
		return false
	}
	return (len(v4) == 0 || slices.Contains(v4, "all")) && (len(v6) == 0 || slices.Contains(v6, "all"))
}

// covers reports whether policy a matches every packet policy b matches,
// judged by object names only. It errs on the side of "no".
func covers(a, b Policy) bool {
	if !a.Enabled || a.Negated || b.Negated || len(a.Users) > 0 || len(a.InternetServices) > 0 {
		return false
	}
	if a.Schedule != "" && a.Schedule != "always" && a.Schedule != b.Schedule {
		return false
	}
	if !setCovers(a.From, b.From, "any") || !setCovers(a.To, b.To, "any") {
		return false
	}
	if !setCovers(a.Services, b.Services, "ALL") {
		return false
	}
	if !famCovers(a.Sources, b.Sources) || !famCovers(a.Sources6, b.Sources6) {
		return false
	}
	if len(b.InternetServices) > 0 {
		return slices.Contains(a.Destinations, "all") && len(b.Destinations6) == 0
	}
	return famCovers(a.Destinations, b.Destinations) && famCovers(a.Destinations6, b.Destinations6)
}

func famCovers(a, b []string) bool {
	if len(b) == 0 {
		return true
	}
	return setCovers(a, b, "all")
}

func setCovers(a, b []string, wildcard string) bool {
	if len(b) == 0 {
		return len(a) == 0 || slices.Contains(a, wildcard)
	}
	if slices.Contains(a, wildcard) {
		return true
	}
	if slices.Contains(b, wildcard) {
		return false
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			return false
		}
	}
	return true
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
		b.WriteString("No findings.\n\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "## [%s] %s\n\n%s\n\nWhat to do: %s\n\n", strings.ToUpper(string(f.Severity)), f.Title, f.Detail, f.Recommendation)
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", n)
	}
	return b.String()
}
