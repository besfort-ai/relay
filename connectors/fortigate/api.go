// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/guard"
)

// FortiOS REST API paths used by this connector. All are read-only.
const (
	PathSystemStatus  = "/api/v2/monitor/system/status"
	PathInterfaces    = "/api/v2/cmdb/system/interface"
	PathZones         = "/api/v2/cmdb/system/zone"
	PathSDWAN         = "/api/v2/cmdb/system/sdwan"
	PathPolicies      = "/api/v2/cmdb/firewall/policy"
	PathPolicyHits    = "/api/v2/monitor/firewall/policy"
	PathAddresses     = "/api/v2/cmdb/firewall/address"
	PathAddrGroups    = "/api/v2/cmdb/firewall/addrgrp"
	PathServices      = "/api/v2/cmdb/firewall.service/custom"
	PathServiceGroups = "/api/v2/cmdb/firewall.service/group"
	PathVPNIPsec      = "/api/v2/monitor/vpn/ipsec"
)

// AllPaths lists every path the connector reads, for docs and the mock API.
var AllPaths = []string{
	PathSystemStatus, PathInterfaces, PathZones, PathSDWAN, PathPolicies, PathPolicyHits,
	PathAddresses, PathAddrGroups, PathServices, PathServiceGroups, PathVPNIPsec,
}

type nameRef struct {
	Name string `json:"name"`
}

func names(refs []nameRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		if r.Name != "" {
			out = append(out, r.Name)
		}
	}
	return out
}

// errNotNumber does not quote the text, because it comes from the device.
var errNotNumber = errors.New("expected a number in the usual range, got something else")

// flexInt decodes numbers that FortiOS sometimes sends as strings.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		*f = flexInt(n)
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	// ParseFloat also takes "NaN" and "Inf". Neither they nor a number that is
	// too large have a whole number to turn into.
	if err != nil || math.IsNaN(n) || math.Abs(n) >= 1<<63 {
		return errNotNumber
	}
	*f = flexInt(n)
	return nil
}

// maybeInt is a flexInt that stays nil when the FortiGate sent no number.
type maybeInt struct{ n *int64 }

func (m *maybeInt) UnmarshalJSON(b []byte) error {
	if s := strings.Trim(string(b), `"`); s == "" || s == "null" {
		m.n = nil
		return nil
	}
	var f flexInt
	if err := f.UnmarshalJSON(b); err != nil {
		return err
	}
	n := int64(f)
	m.n = &n
	return nil
}

// SystemStatus is the trimmed answer of get_system_status.
type SystemStatus struct {
	Device   string `json:"device"`
	Hostname string `json:"hostname"`
	Model    string `json:"model"`
	Firmware string `json:"firmware"`
	Build    int    `json:"build"`
	Serial   string `json:"serial"`
	VDOM     string `json:"vdom,omitempty"`
}

// SystemStatus reads model, hostname and firmware.
func (c *Client) SystemStatus(ctx context.Context) (*SystemStatus, error) {
	var r struct {
		ModelName   string `json:"model_name"`
		ModelNumber string `json:"model_number"`
		Model       string `json:"model"`
		Hostname    string `json:"hostname"`
	}
	env, err := c.get(ctx, PathSystemStatus, &r)
	if err != nil {
		return nil, err
	}
	model := strings.TrimSpace(r.ModelName + " " + r.ModelNumber)
	if model == "" {
		model = r.Model
	}
	return &SystemStatus{
		Device: c.name, Hostname: r.Hostname, Model: model,
		Firmware: env.Version, Build: env.Build, Serial: env.Serial, VDOM: env.VDOM,
	}, nil
}

// Interface is one trimmed interface.
type Interface struct {
	Name        string   `json:"name"`
	Alias       string   `json:"alias,omitempty"`
	Type        string   `json:"type,omitempty"`
	Role        string   `json:"role,omitempty"`
	Status      string   `json:"status,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Address     string   `json:"address,omitempty"`
	AdminAccess []string `json:"admin_access,omitempty"`
	VDOM        string   `json:"vdom,omitempty"`
	Description string   `json:"description,omitempty"`
}

// Interfaces lists interfaces.
func (c *Client) Interfaces(ctx context.Context) ([]Interface, error) {
	var raw []struct {
		Name        string `json:"name"`
		Alias       string `json:"alias"`
		Type        string `json:"type"`
		Role        string `json:"role"`
		Status      string `json:"status"`
		Mode        string `json:"mode"`
		IP          string `json:"ip"`
		AllowAccess string `json:"allowaccess"`
		VDOM        string `json:"vdom"`
		Description string `json:"description"`
	}
	if _, err := c.get(ctx, PathInterfaces, &raw); err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(raw))
	for _, r := range raw {
		out = append(out, Interface{
			Name: r.Name, Alias: r.Alias, Type: r.Type, Role: r.Role, Status: r.Status,
			Mode: r.Mode, Address: ipMaskToPrefix(r.IP), AdminAccess: accessNames(r.AllowAccess),
			VDOM: r.VDOM, Description: r.Description,
		})
	}
	return out, nil
}

// Zones reads which interfaces are in which zone. A policy can name a zone in place of an
// interface.
func (c *Client) Zones(ctx context.Context) (map[string][]string, error) {
	var zones []struct {
		Name       string `json:"name"`
		Interfaces []struct {
			Name string `json:"interface-name"`
		} `json:"interface"`
	}
	if _, err := c.get(ctx, PathZones, &zones); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, z := range zones {
		for _, i := range z.Interfaces {
			out[z.Name] = append(out[z.Name], i.Name)
		}
	}
	return out, nil
}

// SDWANZones reads the same for the zones of SD-WAN, which have a place of their own.
func (c *Client) SDWANZones(ctx context.Context) (map[string][]string, error) {
	var sdwan struct {
		// A key without the right for the network gets empty lists here, without a mark. The
		// FortiGate always has at least its own zone virtual-wan-link.
		Zones   *[]any `json:"zone"`
		Members []struct {
			Interface string `json:"interface"`
			Zone      string `json:"zone"`
		} `json:"members"`
	}
	if _, err := c.get(ctx, PathSDWAN, &sdwan); err != nil {
		return nil, err
	}
	if sdwan.Zones != nil && len(*sdwan.Zones) == 0 {
		return nil, fmt.Errorf("fortigate %s: GET %s: the FortiGate sent no SD-WAN zone at all, not even its own, so they could not be read", c.name, PathSDWAN)
	}
	out := map[string][]string{}
	for _, m := range sdwan.Members {
		out[m.Zone] = append(out[m.Zone], m.Interface)
	}
	return out, nil
}

// accessNames splits FortiOS "ping https ssh" into its names. Text that the
// relay's output check would remove stays in one piece: cut into words, it
// would pass that check.
func accessNames(s string) []string {
	clean, reason := guard.Text(s)
	if reason != "" {
		return []string{s}
	}
	return strings.Fields(clean)
}

// Policy is one trimmed firewall policy, in the order the FortiGate checks them.
type Policy struct {
	ID               int      `json:"id"`
	Name             string   `json:"name,omitempty"`
	Enabled          bool     `json:"enabled"`
	Action           string   `json:"action"`
	From             []string `json:"from"`
	To               []string `json:"to"`
	Sources          []string `json:"sources,omitempty"`
	Destinations     []string `json:"destinations,omitempty"`
	Sources6         []string `json:"sources6,omitempty"`
	Destinations6    []string `json:"destinations6,omitempty"`
	InternetServices []string `json:"internet_services,omitempty"`
	Services         []string `json:"services,omitempty"`
	Users            []string `json:"users,omitempty"`
	Schedule         string   `json:"schedule,omitempty"`
	NAT              bool     `json:"nat"`
	Logging          string   `json:"logging"`
	SecurityProfiles []string `json:"security_profiles,omitempty"`
	ProfileGroup     string   `json:"profile_group,omitempty"`   // it then holds all profiles, the one for encrypted traffic too
	SSLInspection    string   `json:"ssl_inspection,omitempty"`  // the profile that says whether it looks into encrypted traffic
	InspectionMode   string   `json:"inspection_mode,omitempty"` // flow or proxy
	Negated          bool     `json:"negated,omitempty"`
	Comment          string   `json:"comment,omitempty"`
}

type rawPolicy struct {
	PolicyID            int       `json:"policyid"`
	Name                string    `json:"name"`
	Status              string    `json:"status"`
	Action              string    `json:"action"`
	SrcIntf             []nameRef `json:"srcintf"`
	DstIntf             []nameRef `json:"dstintf"`
	SrcAddr             []nameRef `json:"srcaddr"`
	DstAddr             []nameRef `json:"dstaddr"`
	SrcAddr6            []nameRef `json:"srcaddr6"`
	DstAddr6            []nameRef `json:"dstaddr6"`
	InternetService     string    `json:"internet-service"`
	InternetServiceName []nameRef `json:"internet-service-name"`
	Service             []nameRef `json:"service"`
	Groups              []nameRef `json:"groups"`
	Users               []nameRef `json:"users"`
	Schedule            string    `json:"schedule"`
	NAT                 string    `json:"nat"`
	LogTraffic          string    `json:"logtraffic"`
	UTMStatus           string    `json:"utm-status"`
	ProfileType         string    `json:"profile-type"`
	ProfileGroup        string    `json:"profile-group"`
	AVProfile           string    `json:"av-profile"`
	WebfilterProfile    string    `json:"webfilter-profile"`
	IPSSensor           string    `json:"ips-sensor"`
	ApplicationList     string    `json:"application-list"`
	SSLSSHProfile       string    `json:"ssl-ssh-profile"`
	InspectionMode      string    `json:"inspection-mode"`
	SrcAddrNegate       string    `json:"srcaddr-negate"`
	DstAddrNegate       string    `json:"dstaddr-negate"`
	ServiceNegate       string    `json:"service-negate"`
	Comments            string    `json:"comments"`
}

// Policies lists firewall policies in evaluation order.
func (c *Client) Policies(ctx context.Context) ([]Policy, error) {
	var raw []rawPolicy
	if _, err := c.get(ctx, PathPolicies, &raw); err != nil {
		return nil, err
	}
	out := make([]Policy, 0, len(raw))
	for _, r := range raw {
		p := Policy{
			ID: r.PolicyID, Name: r.Name, Enabled: r.Status != "disable", Action: r.Action,
			From: names(r.SrcIntf), To: names(r.DstIntf),
			Sources: names(r.SrcAddr), Destinations: names(r.DstAddr),
			Sources6: names(r.SrcAddr6), Destinations6: names(r.DstAddr6),
			Services: names(r.Service), Schedule: r.Schedule,
			NAT: r.NAT == "enable", Logging: r.LogTraffic, Comment: r.Comments,
			Negated:       r.SrcAddrNegate == "enable" || r.DstAddrNegate == "enable" || r.ServiceNegate == "enable",
			SSLInspection: r.SSLSSHProfile, InspectionMode: r.InspectionMode,
		}
		group := r.ProfileType == "group"
		if group { // the policy's own profiles don't count then
			p.SSLInspection = ""
		}
		if p.Action == "" {
			p.Action = "deny"
		}
		if p.Logging == "" {
			p.Logging = "utm"
		}
		if r.InternetService == "enable" {
			p.InternetServices = names(r.InternetServiceName)
			if len(p.InternetServices) == 0 {
				p.InternetServices = []string{"(internet service)"}
			}
		}
		p.Users = append(names(r.Users), names(r.Groups)...)
		if r.UTMStatus == "enable" {
			if group {
				p.ProfileGroup = r.ProfileGroup
			}
			for _, prof := range []string{r.AVProfile, r.WebfilterProfile, r.IPSSensor, r.ApplicationList} {
				if prof != "" && !group {
					p.SecurityProfiles = append(p.SecurityProfiles, prof)
				}
			}
			if len(p.SecurityProfiles) == 0 {
				p.SecurityProfiles = []string{"(enabled)"}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// PolicyHits are the counters of one policy since the last counter reset.
type PolicyHits struct {
	ID             int        `json:"id"`
	HitCount       *int64     `json:"hit_count,omitempty"` // nil when the FortiGate sent none
	Bytes          int64      `json:"bytes"`
	ActiveSessions int64      `json:"active_sessions"`
	FirstUsed      *time.Time `json:"first_used,omitempty"`
	LastUsed       *time.Time `json:"last_used,omitempty"`
}

// PolicyHits reads hit counters for all policies.
func (c *Client) PolicyHits(ctx context.Context) ([]PolicyHits, error) {
	var raw []struct {
		PolicyID       flexInt  `json:"policyid"`
		HitCount       maybeInt `json:"hit_count"`
		Bytes          flexInt  `json:"bytes"`
		ActiveSessions flexInt  `json:"active_sessions"`
		FirstUsed      flexInt  `json:"first_used"`
		LastUsed       flexInt  `json:"last_used"`
	}
	if _, err := c.get(ctx, PathPolicyHits, &raw); err != nil {
		return nil, err
	}
	out := make([]PolicyHits, 0, len(raw))
	for _, r := range raw {
		if max(r.FirstUsed, r.LastUsed) > lastTime {
			return nil, fmt.Errorf("fortigate %s: GET %s: unexpected results: a time after the year 9999", c.name, PathPolicyHits)
		}
		out = append(out, PolicyHits{
			ID: int(r.PolicyID), HitCount: r.HitCount.n, Bytes: int64(r.Bytes),
			ActiveSessions: int64(r.ActiveSessions),
			FirstUsed:      unixPtr(int64(r.FirstUsed)), LastUsed: unixPtr(int64(r.LastUsed)),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// lastTime is the last second of the year 9999. JSON has no later times.
const lastTime = 253402300799

func unixPtr(s int64) *time.Time {
	if s <= 0 {
		return nil
	}
	t := time.Unix(s, 0).UTC()
	return &t
}

// Address is one address object or address group.
type Address struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Value     string   `json:"value,omitempty"`
	Members   []string `json:"members,omitempty"`
	Interface string   `json:"interface,omitempty"`
	Comment   string   `json:"comment,omitempty"`
}

// Addresses lists IPv4 address objects and address groups.
func (c *Client) Addresses(ctx context.Context) ([]Address, error) {
	var raw []struct {
		Name                string `json:"name"`
		Type                string `json:"type"`
		Subnet              string `json:"subnet"`
		StartIP             string `json:"start-ip"`
		EndIP               string `json:"end-ip"`
		FQDN                string `json:"fqdn"`
		Country             string `json:"country"`
		Wildcard            string `json:"wildcard"`
		AssociatedInterface string `json:"associated-interface"`
		Comment             string `json:"comment"`
	}
	if _, err := c.get(ctx, PathAddresses, &raw); err != nil {
		return nil, err
	}
	var groups []struct {
		Name    string    `json:"name"`
		Member  []nameRef `json:"member"`
		Comment string    `json:"comment"`
	}
	if _, err := c.get(ctx, PathAddrGroups, &groups); err != nil {
		return nil, err
	}
	out := make([]Address, 0, len(raw)+len(groups))
	for _, r := range raw {
		a := Address{Name: r.Name, Kind: r.Type, Interface: r.AssociatedInterface, Comment: r.Comment}
		switch r.Type {
		case "", "ipmask":
			a.Kind = "subnet"
			a.Value = ipMaskToPrefix(r.Subnet)
		case "iprange":
			a.Kind = "range"
			a.Value = r.StartIP + "-" + r.EndIP
		case "fqdn":
			a.Value = r.FQDN
		case "geography":
			a.Kind = "country"
			a.Value = r.Country
		case "wildcard":
			a.Value = r.Wildcard
		}
		out = append(out, a)
	}
	for _, g := range groups {
		out = append(out, Address{Name: g.Name, Kind: "group", Members: names(g.Member), Comment: g.Comment})
	}
	return out, nil
}

// Service is one custom service or service group.
type Service struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Protocol string   `json:"protocol,omitempty"`
	Number   *int64   `json:"protocol_number,omitempty"` // for protocol IP: 0 is every protocol
	ICMPType *int64   `json:"icmp_type,omitempty"`       // nil is every type, 0 is a type of its own
	ICMPCode *int64   `json:"icmp_code,omitempty"`
	TCP      string   `json:"tcp,omitempty"`
	UDP      string   `json:"udp,omitempty"`
	SCTP     string   `json:"sctp,omitempty"`
	Members  []string `json:"members,omitempty"`
	Category string   `json:"category,omitempty"`
	Comment  string   `json:"comment,omitempty"`
}

// Services lists custom services and service groups.
func (c *Client) Services(ctx context.Context) ([]Service, error) {
	var raw []struct {
		Name     string   `json:"name"`
		Protocol string   `json:"protocol"`
		Number   maybeInt `json:"protocol-number"`
		ICMPType maybeInt `json:"icmptype"`
		ICMPCode maybeInt `json:"icmpcode"`
		TCP      string   `json:"tcp-portrange"`
		UDP      string   `json:"udp-portrange"`
		SCTP     string   `json:"sctp-portrange"`
		Category string   `json:"category"`
		Comment  string   `json:"comment"`
	}
	if _, err := c.get(ctx, PathServices, &raw); err != nil {
		return nil, err
	}
	var groups []struct {
		Name    string    `json:"name"`
		Member  []nameRef `json:"member"`
		Comment string    `json:"comment"`
	}
	if _, err := c.get(ctx, PathServiceGroups, &groups); err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(raw)+len(groups))
	for _, r := range raw {
		s := Service{Name: r.Name, Kind: "service", Protocol: r.Protocol, TCP: r.TCP, UDP: r.UDP, SCTP: r.SCTP, Category: r.Category, Comment: r.Comment}
		// The FortiGate sends these fields for other services too, where they mean nothing.
		switch r.Protocol {
		case "IP":
			s.Number = r.Number.n
		case "ICMP", "ICMP6":
			s.ICMPType, s.ICMPCode = r.ICMPType.n, r.ICMPCode.n
		}
		out = append(out, s)
	}
	for _, g := range groups {
		out = append(out, Service{Name: g.Name, Kind: "group", Members: names(g.Member), Comment: g.Comment})
	}
	return out, nil
}

// Tunnel is one IPsec VPN tunnel with its phase 2 selectors.
type Tunnel struct {
	Name          string           `json:"name"`
	RemoteGateway string           `json:"remote_gateway,omitempty"`
	Status        string           `json:"status"`
	UpSelectors   int              `json:"up_selectors"`
	Selectors     []TunnelSelector `json:"selectors,omitempty"`
	BytesIn       int64            `json:"bytes_in"`
	BytesOut      int64            `json:"bytes_out"`
}

// TunnelSelector is one phase 2 selector.
type TunnelSelector struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// VPNTunnels lists IPsec tunnels with their state.
func (c *Client) VPNTunnels(ctx context.Context) ([]Tunnel, error) {
	var raw []struct {
		Name     string  `json:"name"`
		RGwy     string  `json:"rgwy"`
		InBytes  flexInt `json:"incoming_bytes"`
		OutBytes flexInt `json:"outgoing_bytes"`
		ProxyID  []struct {
			P2Name string `json:"p2name"`
			Status string `json:"status"`
		} `json:"proxyid"`
	}
	if _, err := c.get(ctx, PathVPNIPsec, &raw); err != nil {
		return nil, err
	}
	out := make([]Tunnel, 0, len(raw))
	for _, r := range raw {
		t := Tunnel{Name: r.Name, RemoteGateway: r.RGwy, BytesIn: int64(r.InBytes), BytesOut: int64(r.OutBytes), Status: "down"}
		for _, p := range r.ProxyID {
			t.Selectors = append(t.Selectors, TunnelSelector{Name: p.P2Name, Status: p.Status})
			if p.Status == "up" {
				t.UpSelectors++
			}
		}
		switch {
		case t.UpSelectors > 0 && t.UpSelectors == len(r.ProxyID):
			t.Status = "up"
		case t.UpSelectors > 0:
			t.Status = "partly up"
		}
		out = append(out, t)
	}
	return out, nil
}

// ipMaskToPrefix turns FortiOS "10.0.0.1 255.255.255.0" into "10.0.0.1/24".
// Anything it cannot parse is returned unchanged.
func ipMaskToPrefix(s string) string {
	f := strings.Fields(s)
	if len(f) != 2 {
		return s
	}
	ip, err1 := netip.ParseAddr(f[0])
	mask, err2 := netip.ParseAddr(f[1])
	if err1 != nil || err2 != nil || !ip.Is4() || !mask.Is4() {
		return s
	}
	m := mask.As4()
	bits := 0
	seenZero := false
	for _, b := range m {
		for i := 7; i >= 0; i-- {
			if b&(1<<i) != 0 {
				if seenZero {
					return s // not a contiguous mask
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	if ip.IsUnspecified() && bits == 0 {
		return ""
	}
	return netip.PrefixFrom(ip, bits).String()
}
