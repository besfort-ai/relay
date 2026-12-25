// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secret

import (
	"regexp"
	"strings"
	"unicode"
)

// Switches and routers write a secret behind its name without a sign between them:
// "username admin secret 5 $1$...". Such a line looks much like a sentence about passwords, and sentences have
// to stay readable. So these rules also look at where the line begins and ends, and at the value itself.

const (
	gap   = `[ \t]+`
	value = `("[^"\n]+"|'[^'\n]+'|\S+)`
	// In these and in the commands below, a space stands for a gap.
	kind = `(?:(?:[0-9]|encrypted) )?` // how the value is stored
	algo = `(?:md5|sha[0-9-]*(?: [0-9]{3})?|hmac-\S+|cmac-\S+)`
)

var lines = []form{
	// $1$, $5$, $6$, $8$, $9$, $2y$ and others: a hash, or a value that Juniper can turn back.
	{[]string{"$"}, false, like(`()(\$(?:[0-9]{1,2}|2[abxy]|y|gy|apr1|argon2(?:id?|d))\$[^\s"'<>]{5,}[^\s"'<>,;)])`, nil)},
	{[]string{"password", "passwd", "secret", "key", "ascii", "hex"}, true, stored},
	{[]string{"username"}, true, line(`username `+value+` (?:(?:privilege|role|group|algorithm-type) \S+ )*(?:password|secret) `+kind, `role|privilege|group`)},
	{[]string{"snmp-server"}, true, line(`snmp-server community `+kind, `(?i:ro|rw)|view|group|ipv6|use-acl|[0-9]+`)},
	{[]string{"snmp-server"}, true, line(`snmp-server host \S+ (?:(?:traps|informs|vrf \S+) )*(?:version (?:1|2c|3 (?:no)?auth|3 priv) )?`, `udp-port|snmp|bgp|ospf|config|syslog|envmon|cpu|entity|hsrp`)},
	{[]string{"snmp-server"}, true, line(`snmp-server host [^\n]*?community `+kind, `version|udp-port`)},
	{[]string{"snmp-server"}, true, line(`snmp-server user [^\n]*?auth `+algo+` `+kind, `priv|access|localizedkey`)},
	{[]string{"snmp-server"}, true, line(`snmp-server user [^\n]*?priv (?:(?:3?des|aes)(?:-?[0-9]+)? (?:[0-9]{3} )?)?`, `access|localizedkey`)},
	{[]string{"isakmp"}, true, line(`(?:crypto )?isakmp key `+kind, `address|hostname`)},
	{[]string{"pre-shared-key"}, true, line(`(?:ikev[12] )?(?:(?:local|remote)-authentication )?pre-shared-key (?:(?:address|hostname) \S+ (?:\S+ )?key )?`+kind, ``)},
	{[]string{"radius-server", "tacacs-server"}, true, line(`(?:radius|tacacs)-server (?:(?:host \S+|[a-z-]+ [0-9]+|single-connection) )*key `+kind, `[a-z-]+ [0-9]+`)},
	{[]string{"-key"}, true, line(`(?:ip ospf |ntp )?(?:message-digest|authentication)-key [0-9]+ `+algo+` `+kind, `[0-9]+`)},
	{[]string{"ospf"}, true, line(`ip ospf authentication-key `+kind, ``)},
	{[]string{"isis", "-password"}, true, line(`(?:isis |area-|domain-)password `+kind, `level-[12]`)},
	{[]string{"nhrp", "vrrp"}, true, line(`(?:ip nhrp authentication|vrrp [0-9]+ authentication text) `, ``)},
	{[]string{"key-string"}, true, line(`key-string `+kind, ``)},
	{[]string{"neighbor", "ppp"}, true, line(`(?:neighbor \S+|ppp (?:chap|pap)) password `+kind, ``)},
	{[]string{"enable"}, true, line(`enable (?:password|secret) (?:level [0-9]+ )?`+kind, never)},
	// A command: "--password x". The word behind it can also be about it.
	{[]string{"--"}, false, option},
	{[]string{"pin"}, true, like(`(?i)((?:token|admin)`+gap+`pin`+gap+`)([0-9]{4,12})(?:$|[^0-9a-z])`, nil)},
}

// never is for commands that look the same in a sentence, such as "enable password rotation".
const never = "\n"

// aboutIt are words that follow the name of a secret in a sentence, in English and in German.
var aboutIt = regexp.MustCompile(`(?i)^(?:an?|and|are|as|at|by|can|community|configuration|configured|does|exchange|failed|failure|for|from|has|if|in|is|key|lifetime|login|management|mismatch|missing|monitoring|must|names?|not|of|on|only|or|policy|plus|port|protected|protection|required|rotation|settings?|should|strings?|that|the|to|traps|unreachable|version|was|were|when|which|will|with|without|wrong` +
	`|changed|down|expired|forgotten|incorrect|invalid|lost|offline|rejected|refused|removed|reset|rotated|unknown|updated|used` +
	`|abgelaufen|aus|entfernt|erreichbar|falsch|fehlt|fehlerhaft|geändert|gesperrt|nicht|oder|unbekannt|und|ungültig|vergessen)$`)

var (
	address = regexp.MustCompile(`^(?:[0-9]+\.[0-9.]+|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)(?:/[0-9]+)?$`)
	// The signs ":" and "=" as in an address can stand before a placeholder.
	placed = regexp.MustCompile(`^["']?(?:%(?:25)*3[AaDd])?["']?$`)
)

// valueAt cuts a value to what belongs to it, and reports whether it is still there.
func valueAt(text string, from, to int) (string, bool) {
	for _, p := range []string{RemovedByRelay, RemovedByServer} {
		if at := strings.Index(text[from:min(len(text), to+len(p))], p); at >= 0 && placed.MatchString(text[from:from+at]) {
			return "", false
		}
	}
	v := text[from:to]
	if !quotedValue(v) {
		v = strings.TrimRight(v, `"',;)}]`)
	}
	return v, v != ""
}

func unusual(v string) bool { return quotedValue(v) || mixed(firstOf(v)) }

// startsLine reports whether nothing but a few blanks stands in front of a place in its line.
func startsLine(text string, at int) bool {
	const deep = 40
	before := strings.TrimRight(text[max(0, at-deep):at], " \t")
	return before == "" && at < deep || strings.HasSuffix(before, "\n")
}

// line finds the value behind a command. More are the words that can follow it.
func line(command, more string) func(string) [][2]int {
	re := regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-])(` + strings.ReplaceAll(command, " ", gap) + `)` + value)
	last := `^[ \t]*(?:$|[\r\n!]`
	if more != "" {
		last += `|(?:` + strings.ReplaceAll(more, " ", gap) + `)(?:\s|$)`
	}
	end := regexp.MustCompile(last + `)`)
	return func(text string) (found [][2]int) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			last := len(m) - 2
			v, ok := valueAt(text, m[last], m[last+1])
			if !ok || address.MatchString(v) {
				continue
			}
			to := m[last] + len(v)
			if !unusual(v) {
				word := text[m[2] : m[2]+strings.IndexAny(text[m[2]:m[3]], " \t")]
				user := ""
				if last > 4 {
					user = text[m[4]:m[5]]
				}
				if more == never || !startsLine(text, m[2]) || strings.ContainsFunc(word, unicode.IsUpper) || !end.MatchString(text[to:]) || aboutIt.MatchString(v) || aboutIt.MatchString(user) {
					continue
				}
			}
			found = append(found, [2]int{m[last], to})
		}
		return found
	}
}

var (
	storedValue = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.-])(?:password|passwd|secret|key|ascii|hex)` + gap + `([067])` + gap + value)
	turnedBack  = regexp.MustCompile(`^[01][0-9](?:[0-9A-Fa-f]{2}){2,}$`)
)

// stored finds a value behind the kind it is stored as: 0 is readable, 6 and 7 can be turned back.
// The hashes have a form of their own.
func stored(text string) (found [][2]int) {
	for _, m := range storedValue.FindAllStringSubmatchIndex(text, -1) {
		v, ok := valueAt(text, m[4], m[5])
		switch text[m[2]] {
		case '0':
			ok = ok && unusual(v) && !address.MatchString(v)
		case '6':
			ok = ok && random(v, 20)
		case '7':
			ok = ok && turnedBack.MatchString(strings.Trim(v, `"'`))
		}
		if ok {
			found = append(found, [2]int{m[4], m[4] + len(v)})
		}
	}
	return found
}

var options = regexp.MustCompile(`(?:^|[\s"'(` + "`" + `])--([\pL][\pL\pN_.-]*)` + gap + value)

// option finds secrets behind the options of a command.
func option(text string) (found [][2]int) {
	for _, m := range options.FindAllStringSubmatchIndex(text, -1) {
		if v, ok := valueAt(text, m[4], m[5]); ok && v[0] != '-' && unusual(v) && Field(text[m[2]:m[3]]) {
			found = append(found, [2]int{m[4], m[4] + len(v)})
		}
	}
	return found
}
