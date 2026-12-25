// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/relay/internal/checks"
	"github.com/besfort-ai/relay/internal/guard"
)

// Limits of the checks. Microsoft names 90 and 180 days in its own assessments.
const (
	inactiveDays = 90
	unusedDays   = 30
	adminPwdDays = 365
	krbtgtDays   = 180
	manyAdmins   = 5
	shortLength  = 8 // Microsoft asks for at least 8
)

// Report is the result of the domain review. The relay computes it; the model only explains it.
type Report struct {
	Device      string         `json:"device"`
	Domain      string         `json:"domain,omitempty"`
	GeneratedAt time.Time      `json:"generated_at"`
	Users       int            `json:"users_reviewed"`
	Enabled     int            `json:"users_enabled"`
	Computers   int            `json:"computers_reviewed"`
	Counts      map[string]int `json:"counts"`
	CountsByID  map[string]int `json:"counts_by_id"`
	// NotChecked are checks without an answer, or with one that has gaps.
	NotChecked []Gap            `json:"not_checked"`
	Findings   []checks.Finding `json:"findings"`
	Checks     []*checks.Check  `json:"checks"`
	Notes      []string         `json:"notes"`
}

// Gap says what a check could not look at, and why.
type Gap = checks.Gap

// ReviewPage is a part of a report. Everything but the findings is about the whole report.
type ReviewPage struct {
	*Report
	Total  int  `json:"total"`
	Offset int  `json:"offset"`
	More   bool `json:"more"`
}

// Page returns some of the findings.
func (r *Report) Page(a PageArgs) (*ReviewPage, error) {
	p, err := page(r.Device, r.Findings, a)
	if err != nil {
		return nil, err
	}
	part := *r
	part.Findings = p.Items
	return &ReviewPage{Report: &part, Total: p.Total, Offset: p.Offset, More: p.More}, nil
}

// Review reads one domain and runs all checks.
func (c *Connector) Review(ctx context.Context, device string) (*Report, error) {
	return with(ctx, c, device, func(s *session) (*Report, error) { return s.review(ctx, c.now()) })
}

func (r *Report) found(c *checks.Check, severity checks.Severity, object, title, detail string) {
	f := c.Found(object, title, detail)
	f.Severity = severity
	r.Findings = append(r.Findings, f)
}

func (r *Report) gap(reason string, all ...*checks.Check) {
	for _, c := range all {
		r.NotChecked = append(r.NotChecked, Gap{ID: c.ID, Title: c.Title, Reason: reason})
	}
}

// review reads step by step. A step that fails leaves its checks open, and the report says so.
func (s *session) review(ctx context.Context, now time.Time) (*Report, error) {
	r := &Report{
		Device: s.c.cfg.Name, GeneratedAt: now, Counts: map[string]int{}, CountsByID: map[string]int{}, NotChecked: []Gap{}, Findings: []checks.Finding{},
		Notes: []string{
			"Disabled accounts count only when they are still in an admin group (" + checkDisabledAdmin.ID + ").",
			"The relay read the directory only, with the rights of its own account. No finding does not mean that everything is fine.",
		},
	}
	why := func(err error) string { text, _ := guard.Error(err); return text }

	domain, errDomain := s.domain()
	if errDomain == nil {
		r.Domain = domain.Domain
		r.passwordRules(domain)
		if domain.Reversible {
			r.found(checkReversible, checkReversible.Severity, "domain "+checks.Name(domain.Domain), "The whole domain stores passwords so that they can be turned back",
				"The password rules of the domain have \"Store passwords using reversible encryption\" turned on.")
		}
	} else {
		r.gap("The password rules of the domain: "+why(errDomain), checkReversible, checkPasswordRules)
	}
	perUser := []*checks.Check{checkNeverExpires, checkNoPassword, checkReversible, checkNoPreauth, checkDES, checkInactive, checkNeverUsed, checkDescription, checkDelegation}
	perAdmin := []*checks.Check{checkDisabledAdmin, checkOldAdmin, checkAdminService, checkEverybody}
	age := s.signInAge()
	if age.why == "" {
		r.Notes = append(r.Notes, fmt.Sprintf("The last sign-in can be up to %d days too old in the directory. So an account counts as not used only when the directory says %d days.", age.days, inactiveDays+age.days))
	}
	admins, wide, missing, empty, errAdmins := s.privileged()
	users, errUsers := s.accounts("(sAMAccountType=805306368)", nil)
	if errDomain != nil && errAdmins != nil && errUsers != nil {
		return nil, errUsers // nothing could be read
	}

	isAdmin := map[string]bool{}
	if errAdmins != nil {
		r.gap(why(errAdmins), append([]*checks.Check{checkManyAdmins}, perAdmin...)...)
		r.Notes = append(r.Notes, "Who is an administrator could not be read. So accounts of administrators have the severity of ordinary ones.")
	} else {
		for _, a := range admins {
			isAdmin[a.DN] = true
		}
		r.administrators(ctx, admins, now)
		for _, g := range wide {
			r.found(checkEverybody, checkEverybody.Severity, "group "+checks.Name(g.Name), "Everybody in "+checks.Name(g.Name)+" has the rights of an administrator", g.in()+" "+everybodyIn(g.Account))
		}
		// They count here too, even when the list of users has them as well.
		if n := howMany(admins, func(a Privileged) bool {
			return (a.StateUnknown && !a.signsIn() || a.Kind == kindHidden) && s.own(a.DN)
		}); n > 0 {
			r.gap(fmt.Sprintf("Members of admin groups in this domain that the relay's account can't read: %d.", n), perUser...)
		}
		if hidden := hiddenGroups(missing); hidden != "" {
			r.gap(hidden, perAdmin...)
		}
		r.Notes = append(r.Notes, whichAdmins(missing)...)
		if len(empty) > 0 {
			r.gap(nobodyIn(empty), append([]*checks.Check{checkManyAdmins}, perAdmin...)...)
		}
	}
	if errUsers != nil {
		r.gap(why(errUsers), append(perUser, checkKrbtgt)...)
	} else {
		r.users(users, isAdmin, perUser, age, now)
	}
	if computers, err := s.accounts("(sAMAccountType=805306369)", nil); err != nil {
		r.gap(why(err), checkOldWindows, checkOldComputer, checkDelegation)
	} else {
		r.computers(computers, age, now)
	}
	for _, step := range []struct {
		check *checks.Check
		run   func(*Report) error
	}{{checkQuota, s.quota}, {checkRecycleBin, s.recycleBin}, {checkCircle, s.circles}} {
		if err := step.run(r); err != nil {
			r.gap(why(err), step.check)
		}
	}
	err := checks.Sentences(ctx, r.Findings, r.NotChecked, r.Notes) // first, so that the order comes from what is shown
	r.finish()
	return r, err
}

// own reports whether somebody is in this domain, and not in one below it or only listed here for another one.
func (s *session) own(dn string) bool {
	base, err := ldap.ParseDN(s.base)
	who, err2 := ldap.ParseDN(dn)
	if err != nil || err2 != nil || !base.AncestorOfFold(who) {
		return false
	}
	top := who.RDNs[len(who.RDNs)-len(base.RDNs)-1].Attributes[0]
	return !strings.EqualFold(top.Type, "DC") && !strings.EqualFold(top.Value, "ForeignSecurityPrincipals")
}

// in says which admin groups somebody is in.
func (p Privileged) in() string {
	var groups []string
	for _, g := range p.Groups {
		groups = append(groups, strings.Join(checks.Names(append([]string{g.Group}, g.Through...)), " through "))
	}
	return "It is in " + strings.Join(groups, ", ") + "."
}

func howMany[T any](all []T, is func(T) bool) (n int) {
	for _, one := range all {
		if is(one) {
			n++
		}
	}
	return n
}

// users runs the checks that look at one account at a time: those in perUser, and the one for krbtgt.
func (r *Report) users(all []Account, isAdmin map[string]bool, perUser []*checks.Check, passedOn *signInAge, now time.Time) {
	r.Users = len(all)
	unknown, noSignIn, noCreated, signIns, krbtgt := 0, 0, 0, false, false
	for _, u := range all {
		if len(u.sid) == 28 && binary.LittleEndian.Uint32(u.sid[24:]) == 502 {
			krbtgt = true
			switch age, known := days(u.PwdLastSet, now); {
			case !known:
				r.gap("The age of the password could not be read.", checkKrbtgt)
			case age > krbtgtDays:
				r.found(checkKrbtgt, checkKrbtgt.Severity, "user "+checks.Name(u.Name), fmt.Sprintf("The password of krbtgt is %d days old", age), "It was last changed on "+u.PwdLastSet.Format("2 January 2006")+".")
			}
			continue
		}
		signIns = signIns || u.LastSignIn != nil
		if u.StateUnknown || u.Kind == kindHidden {
			unknown++
			continue
		}
		if u.disabled() {
			continue
		}
		r.Enabled++
		name := checks.Name(u.Name)
		object, who, admin := "user "+name, "The account "+name, isAdmin[u.DN]
		if admin {
			who = "The administrator " + name
		}
		rate := func(ordinary, administrator checks.Severity) checks.Severity {
			if admin {
				return administrator
			}
			return ordinary
		}
		if u.NeverExpires {
			detail := "The date of the last change could not be read."
			switch {
			case u.PwdLastSet != nil:
				detail = "It was last changed on " + u.PwdLastSet.Format("2 January 2006") + "."
			case u.MustChange:
				detail = "It has to be changed at the next sign-in, or nobody ever set it."
			}
			r.found(checkNeverExpires, rate(checks.Low, checks.Medium), object, "The password of "+name+" never expires", detail)
		}
		for _, f := range []struct {
			flag   int64
			check  *checks.Check
			title  string
			detail string
		}{
			{0x20, checkNoPassword, who + " needs no password", "The account has the option PASSWD_NOTREQD. This does not say that its password is empty now."},
			{0x80, checkReversible, "The password of " + name + " is stored so that it can be turned back", "The account has the option \"Store password using reversible encryption\"."},
			{0x400000, checkNoPreauth, who + " signs in without Kerberos pre-authentication", "The account has the option \"Do not require Kerberos preauthentication\"."},
			{0x200000, checkDES, who + " may only use DES encryption", "The account has the option \"Use only Kerberos DES encryption types for this account\"."},
			{trustedForDelegation, checkDelegation, who + " is trusted for delegation to every service", "The account has the option \"Trust this user for delegation to any service\"."},
		} {
			if u.flags&f.flag != 0 {
				r.found(f.check, rate(f.check.Severity, checks.High), object, f.title, f.detail)
			}
		}
		last, signedIn := days(u.LastSignIn, now)
		age, made := days(u.Created, now)
		switch {
		case passedOn.why != "": // said below
		case u.SignInUnknown:
			noSignIn++
		case !signedIn && !made:
			noCreated++
		case signedIn && last > inactiveDays+passedOn.days:
			r.found(checkInactive, rate(checks.Low, checks.Medium), object, fmt.Sprintf("%s was not used for more than %d days", who, inactiveDays), "The last sign-in in the directory is from "+u.LastSignIn.Format("2 January 2006")+".")
		case !signedIn && age > unusedDays:
			r.found(checkNeverUsed, rate(checks.Low, checks.Medium), object, who+" was never used", "It was made on "+u.Created.Format("2 January 2006")+".")
		}
		if u.passwordInText {
			r.found(checkDescription, rate(checks.Medium, checks.High), object, "The description of "+name+" may hold a password", "The relay does not show the description.")
		}
	}
	// The relay itself signs in with an account of the domain, so there is always one that is enabled and signs in.
	switch {
	case unknown > 0:
		r.gap(fmt.Sprintf("The relay's account may not read the state of %d of %d users.", unknown, len(all)), perUser...)
	case r.Enabled == 0:
		r.gap("The relay's account can't see any enabled user, not even itself.", perUser...)
	}
	switch {
	case r.Enabled == 0: // said above
	case passedOn.why != "":
		r.gap(passedOn.why+" So nobody can tell here who is unused.", checkInactive, checkNeverUsed)
	case signIns:
		if noSignIn > 0 {
			r.gap(fmt.Sprintf("Nobody knows here when %d of %d enabled users last signed in: the relay's account may not read it, this domain controller doesn't know, or the date is in the future. They can be unused.", noSignIn, r.Enabled), checkInactive, checkNeverUsed)
		}
		if noCreated > 0 {
			r.gap(fmt.Sprintf("Users who never signed in, and the relay's account can't see since when they are there: %d.", noCreated), checkNeverUsed)
		}
	default:
		r.Findings = slices.DeleteFunc(r.Findings, func(f checks.Finding) bool { return f.ID == checkNeverUsed.ID })
		r.gap("The relay's account can't see the last sign-in of anybody.", checkInactive, checkNeverUsed)
	}
	if !krbtgt {
		r.gap("The relay's account can't see the account krbtgt.", checkKrbtgt)
	}
}

// administrators runs the checks on everybody in an admin group.
func (r *Report) administrators(ctx context.Context, all []Privileged, now time.Time) {
	var domainAdmins []string
	domainAdminsName := ""
	unknown, unknownDomain, noDate := 0, 0, 0
	for _, a := range all {
		inDomainAdmins := false
		for _, g := range a.Groups {
			if g.domainAdmins {
				inDomainAdmins, domainAdminsName = true, g.Group
			}
		}
		if a.StateUnknown || a.Kind == kindForeign || a.Kind == kindHidden {
			unknown++
			if inDomainAdmins {
				unknownDomain++
			}
			continue
		}
		name := checks.Name(a.Name)
		object, in := a.Kind+" "+name, a.in()
		if a.Kind == kindBuiltin {
			r.identity(a.Name, object, in)
			continue
		}
		if !a.signsIn() {
			continue
		}
		if a.disabled() {
			r.found(checkDisabledAdmin, checkDisabledAdmin.Severity, object, "The disabled account "+name+" is still in an admin group", in)
			continue
		}
		if inDomainAdmins {
			domainAdmins = append(domainAdmins, a.Name)
		}
		if a.Kind != kindUser {
			continue // Windows looks after the password of a computer or a managed service account
		}
		if age, known := days(a.PwdLastSet, now); known && age > adminPwdDays {
			r.found(checkOldAdmin, checkOldAdmin.Severity, object, fmt.Sprintf("The password of the administrator %s is %d days old", name, age), in)
		} else if !known && !a.MustChange {
			noDate++
		}
		if a.service {
			r.found(checkAdminService, checkAdminService.Severity, object, "The administrator "+name+" has a service name", in)
		}
	}
	if n := len(domainAdmins); n > manyAdmins {
		sortShown(ctx, domainAdmins, itself, nil)
		names := strings.Join(checks.Names(domainAdmins[:min(n, 20)]), ", ")
		if n > 20 {
			names += fmt.Sprintf(" and %d more", n-20)
		}
		r.found(checkManyAdmins, checkManyAdmins.Severity, "group "+checks.Name(domainAdminsName), fmt.Sprintf("%s has %d enabled members", checks.Name(domainAdminsName), n), "Also through other groups: "+names+".")
	}
	if unknownDomain > 0 {
		r.gap(fmt.Sprintf("Members of Domain Admins whose state the relay can't see: %d.", unknownDomain), checkManyAdmins)
	}
	if unknown > 0 {
		r.gap(fmt.Sprintf("Members of admin groups whose state the relay can't see: %d. They may be in another domain, or be a whole group.", unknown), checkDisabledAdmin, checkOldAdmin, checkAdminService, checkEverybody)
	}
	if noDate > 0 {
		r.gap(fmt.Sprintf("The age of the password of %d administrators could not be read.", noDate), checkOldAdmin)
	}
}

// identity is for one that stands for many people, or for a part of Windows, in an admin group.
func (r *Report) identity(name, object, in string) {
	switch name {
	case "System", "Enterprise Domain Controllers": // they have these rights anyway
	case "Everyone", "Network", "Interactive", "Anonymous Logon", "Authenticated Users", "Remote Interactive Logon", "This Organization", "IUSR":
		r.found(checkEverybody, checkEverybody.Severity, object, name+" has the rights of an administrator", in+" It is not a single account, but stands for many people.")
	default:
		r.gap("The relay doesn't know who "+checks.Name(name)+" stands for. "+in, checkEverybody)
	}
}

// days is how long ago something was. It is false when nobody knows, also for a date in the future.
func days(t *time.Time, now time.Time) (int, bool) {
	if t == nil || t.After(now.AddDate(0, 0, 1)) {
		return 0, false
	}
	return int(now.Sub(*t) / (24 * time.Hour)), true
}

func (r *Report) finish() {
	slices.SortStableFunc(r.Findings, func(a, b checks.Finding) int {
		return cmp.Or(slices.Index(checks.Severities, a.Severity)-slices.Index(checks.Severities, b.Severity), strings.Compare(a.ID, b.ID),
			strings.Compare(strings.ToLower(a.Object), strings.ToLower(b.Object)))
	})
	for _, f := range r.Findings {
		r.Counts[string(f.Severity)]++
		r.CountsByID[f.ID]++
	}
	r.Checks = checks.Used(Checks.Checks, r.Findings, func(f checks.Finding) string { return f.ID })
}

// Markdown is the report for people. What could not be checked stands at the top.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Active Directory review: %s\n\n", checks.InMarkdown(r.Device))
	if r.Domain != "" {
		fmt.Fprintf(&b, "Domain %s. ", checks.InMarkdown(r.Domain))
	}
	fmt.Fprintf(&b, "Generated %s. %d users, %d enabled, %d computers.\n\n", r.GeneratedAt.Format("2 Jan 2006 15:04 MST"), r.Users, r.Enabled, r.Computers)
	fmt.Fprintf(&b, "| High | Medium | Low | Info |\n|---|---|---|---|\n| %d | %d | %d | %d |\n\n", r.Counts["high"], r.Counts["medium"], r.Counts["low"], r.Counts["info"])
	if len(r.NotChecked) > 0 {
		b.WriteString("## Could not be checked, or only in part\n\n")
		for _, g := range r.NotChecked {
			fmt.Fprintf(&b, "- %s, %s: %s\n", g.ID, g.Title, checks.InMarkdown(g.Reason))
		}
		b.WriteString("\n")
	}
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n\n")
	}
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "## [%s] %s (%s)\n\n%s\n\n", strings.ToUpper(string(f.Severity)), checks.InMarkdown(f.Title), f.ID, checks.InMarkdown(f.Detail))
		if i+1 < len(r.Findings) && r.Findings[i+1].ID == f.ID {
			continue // the reason stands once, after the last of them
		}
		for _, c := range r.Checks {
			if c.ID == f.ID {
				fmt.Fprintf(&b, "Why it matters: %s\n\nWhat to do: %s\n\n", c.Reason, c.Fix)
			}
		}
	}
	b.WriteString("## Notes\n\n")
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- %s\n", checks.InMarkdown(n))
	}
	return b.String()
}
