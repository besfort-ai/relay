// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import "github.com/besfort-ai/relay/internal/checks"

// Where Fortinet describes these things.
const (
	docsPolicy   = "https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy"
	docsProfiles = "https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/889496/security-profiles"
	docsAdmin    = "https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/555436/hardening"
)

var (
	allowsEverything = &checks.Check{ID: "FGT-001", Title: "A policy allows everything", Severity: checks.High,
		Reason: "Everything on one side can reach everything on the other side with any service, an infected computer too.",
		Fix:    "Limit it to the sources, destinations and services that are really needed.",
		Docs:   docsPolicy}
	allowsAllOutbound = &checks.Check{ID: "FGT-002", Title: "An outbound policy allows every service to the internet", Severity: checks.Medium,
		Reason: "Malware can send data out and get orders over any port. This is common in small offices, and still worth tightening.",
		Fix:    "Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on.",
		Docs:   docsPolicy}
	opensService = &checks.Check{ID: "FGT-003", Title: "A policy opens a risky service to the whole internet", Severity: checks.High,
		Reason: "RDP, SMB, SSH and Telnet are searched for and attacked all the time, and ALL includes them. One weak password or missing update lets somebody in.",
		Fix:    "Put these services behind the VPN, or restrict the source to known addresses.",
		Docs:   docsPolicy}
	noLogging = &checks.Check{ID: "FGT-004", Title: "A policy does not log allowed traffic", Severity: checks.Medium,
		Reason: "After an incident nobody can see who reached what.",
		Fix:    "Set Log allowed traffic to All sessions. Security events is enough only when the policy has security profiles, and then logs only what they find.",
		Docs:   docsPolicy}
	notInspected = &checks.Check{ID: "FGT-005", Title: "Internet traffic is not inspected", Severity: checks.Low,
		Reason: "Without a security profile the firewall looks at addresses and ports only, so it lets known malware and attacks through. And with a profile it sees what is inside encrypted traffic, such as HTTPS, only when the policy also has an SSL inspection profile that decrypts it, such as deep-inspection.",
		Fix:    "Apply at least IPS and web filtering if the license includes them, together with an SSL inspection profile.",
		Docs:   docsProfiles}
	neverApplies = &checks.Check{ID: "FGT-006", Title: "A policy is hidden by an earlier one", Severity: checks.Medium,
		Unless: "high when the earlier policy has the opposite action",
		Reason: "The policy never applies. Whoever reads or changes it thinks it does something, and it does nothing.",
		Fix:    "Move it above the earlier policy, narrow the earlier one, or delete it.",
		Docs:   docsPolicy}
	neverUsed = &checks.Check{ID: "FGT-007", Title: "A policy has no hits", Severity: checks.Low,
		Reason: "If it allows something, it is an opening that may not be needed. And every extra policy makes the list harder to check.",
		Fix:    "Check whether it is still needed; disable it for a while before deleting."}
	longUnused = &checks.Check{ID: "FGT-008", Title: "A policy was not used for 90 days", Severity: checks.Low,
		Reason: "What it was made for may be gone. If it allows something, the opening is still there.",
		Fix:    "Check whether it is still needed."}
	switchedOff = &checks.Check{ID: "FGT-009", Title: "A policy is disabled or has run out", Severity: checks.Info,
		Reason: "It has no effect now, but it makes the list longer, and somebody can switch it on or change its dates by mistake.",
		Fix:    "Delete it if nobody needs it, or note in its comment why it is kept."}
	adminFromInternet = &checks.Check{ID: "FGT-010", Title: "Admin access on an internet interface", Severity: checks.Medium,
		Unless: "high for HTTP and Telnet, because they send passwords unencrypted; HTTPS, SSH and SNMP stay medium",
		Reason: "Unless trusted hosts limit it, anybody on the internet can try passwords and known bugs on the firewall's own management.",
		Fix:    "Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin.",
		Docs:   docsAdmin}
)

// Checks are all checks of the firewall review.
var Checks = checks.System{Name: "FortiGate", Checks: []*checks.Check{
	allowsEverything, allowsAllOutbound, opensService, noLogging, notInspected,
	neverApplies, neverUsed, longUnused, switchedOff, adminFromInternet,
}}

// ruleNames are the names of the checks from before they had an ID. Answers keep them.
var ruleNames = map[string]string{
	"FGT-001": "any_any_accept",
	"FGT-002": "any_any_accept",
	"FGT-003": "internet_exposed_service",
	"FGT-004": "logging_off",
	"FGT-005": "no_security_profiles",
	"FGT-006": "shadowed_policy",
	"FGT-007": "unused_policy",
	"FGT-008": "stale_policy",
	"FGT-009": "disabled_policy",
	"FGT-010": "admin_access_on_wan",
}
