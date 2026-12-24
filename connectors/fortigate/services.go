// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/relay/internal/checks"
)

// Names of FortiOS's own services that should never be open to the whole internet.
var riskyInbound = map[string]bool{
	"ALL": true, "RDP": true, "SMB": true, "SAMBA": true, "TELNET": true, "FTP": true,
	"SNMP": true, "MS-SQL": true, "MYSQL": true, "VNC": true, "SSH": true, "LDAP": true,
	"NetBIOS": true, "NETBIOS": true, "WINS": true, "TFTP": true, "ALL_TCP": true, "ALL_UDP": true,
}

// riskyPorts are the ports of the same services, whatever a service on the FortiGate is called.
var riskyPorts = []struct {
	protocol string
	port     int
	name     string
}{
	{"TCP", 21, "FTP"}, {"TCP", 22, "SSH"}, {"TCP", 23, "TELNET"}, {"UDP", 69, "TFTP"}, {"UDP", 137, "NetBIOS"}, {"UDP", 138, "NetBIOS"}, {"TCP", 139, "NetBIOS"},
	{"TCP", 161, "SNMP"}, {"UDP", 161, "SNMP"}, {"TCP", 162, "SNMP"}, {"UDP", 162, "SNMP"}, {"TCP", 389, "LDAP"},
	{"UDP", 389, "LDAP"}, {"TCP", 445, "SMB"}, {"TCP", 1433, "MS-SQL"}, {"TCP", 1434, "MS-SQL"}, {"TCP", 1512, "WINS"}, {"UDP", 1512, "WINS"},
	{"TCP", 3306, "MYSQL"}, {"TCP", 3389, "RDP"}, {"UDP", 3389, "RDP"}, {"TCP", 5900, "VNC"},
}

// opened is what a service lets in that should not be open to the internet: the risky services in
// it, by name. When nobody can tell all of it, sure is false.
type opened struct {
	risky []string
	sure  bool
}

// openedBy works out each service once, also when many groups share it.
type openedBy struct {
	services map[string]Service
	known    map[string]opened
}

func (o openedBy) of(name string) opened {
	if riskyInbound[name] {
		return opened{[]string{name}, true}
	}
	if r, ok := o.known[name]; ok {
		return r
	}
	o.known[name] = opened{} // for a group inside itself: nobody can tell
	r := o.workOut(name)
	o.known[name] = r
	return r
}

func (o openedBy) workOut(name string) (out opened) {
	s, ok := o.services[name]
	if !ok {
		return opened{}
	}
	out.sure = len(s.NotSent) == 0
	add := func(names ...string) {
		for _, n := range names {
			if !slices.Contains(out.risky, n) {
				out.risky = append(out.risky, n)
			}
		}
	}
	switch {
	case s.Kind == "group":
		for _, m := range s.Members {
			r := o.of(m)
			add(r.risky...)
			out.sure = out.sure && r.sure
		}
	case s.Protocol == "IP":
		if s.Number == nil {
			return opened{}
		}
		if n, ok := map[int64]string{0: "ALL", 6: "ALL_TCP", 17: "ALL_UDP"}[*s.Number]; ok {
			add(n)
		}
	case strings.HasPrefix(s.Protocol, "ICMP"):
	case strings.HasPrefix(s.Protocol, "TCP"):
		for _, x := range [][2]string{{"TCP", s.TCP}, {"UDP", s.UDP}} {
			for _, part := range strings.Fields(x[1]) {
				from, to, ok := ports(part)
				if !ok {
					out.sure = false
					continue
				}
				for _, r := range riskyPorts {
					if r.protocol == x[0] && from <= r.port && r.port <= to {
						add(r.name)
					}
				}
			}
		}
	default: // for the web proxy
		return opened{}
	}
	return out
}

// ports reads "3389", "3380-3400" or "3389:1024-65535", where the part behind the colon is
// where the traffic comes from.
func ports(s string) (from, to int, ok bool) {
	s, _, _ = strings.Cut(s, ":")
	low, high, ranged := strings.Cut(s, "-")
	from, err := strconv.Atoi(low)
	if err != nil {
		return 0, 0, false
	}
	if !ranged {
		return from, from, true
	}
	to, err = strconv.Atoi(high)
	return from, to, err == nil && from <= to
}

// described is a service with what is risky in it, for a sentence.
func described(name string, risky []string) string {
	if slices.Equal(risky, []string{name}) {
		return name
	}
	return fmt.Sprintf("%s (%s)", checks.Name(name), strings.Join(risky, ", "))
}
