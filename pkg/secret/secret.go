// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package secret tells what a secret looks like: by the name of its field, by its form, and in
// a text that names it, such as "password=...". Other programs, such as the Besfort server, can
// use the same rules.
package secret

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Placeholders stand where a secret was. They are no secrets themselves.
const (
	RemovedByRelay  = "[removed by relay: secret]"
	RemovedByServer = "[removed: secret]"
)

// Names are compared as words in lower case, so "adminPassword", "admin-password" and
// "ADMIN_PASSWORD" are the same.
var (
	separators = regexp.MustCompile(`[^\pL\pN]+`)
	fortiToken = regexp.MustCompile(`(?i)forti[ _-]?tokens?`) // a product, however it is written. It has a serial number
	camelCase  = regexp.MustCompile(`([\p{Ll}\pN])(\p{Lu})|(\p{Lu})(\p{Lu}\p{Ll})`)
	// word is one word of a name. The first group also ends longer words, as in "dbpass".
	word = regexp.MustCompile(`^(?:.*(?:pass|passe|pwd|pw|psk)|pin|otp|totp|jwt|creds?)[0-9]*$`)
	// password is what a name of a password holds. Nothing else is called like this.
	password = []string{"passw", "passphrase", "passcode", "kennwort", "secret", "psk", "pwd"}
	// others can hold a secret, but the words are also used for other things.
	others = []string{"token", "credential", "community", "authorization", "cookie", "keymaterial",
		"apikey", "privatekey", "privkey", "sharedkey", "authkey", "accesskey", "encryptionkey"}
	// Words and names that only sound like it.
	otherWord = regexp.MustCompile(`(?:com|by|sur|over|under|tres|im)passe?$|^secretar(?:y|ies|iat)$|^passwor(?:dless|t(?:richtlinien?|regeln?|länge|alter))$|^fortitoken$`)
	otherKey  = regexp.MustCompile(`^(?:mon|tur|don|hoc|joc|whis|hot|m)?keys?$`)
	otherName = regexp.MustCompile(`(?:primary|foreign|public|sort|group|partition|cache|origin|registry|object)keys?$|(?:key|certificate|cert|tls|ssl|server)pins?$|pin(?:sha[0-9]+|spki)$|^loadcredential(?:encrypted)?$`)
	// about is what a name says when it is about passwords and holds none, as in "pwd_min_length".
	about = regexp.MustCompile(`^(?:policy|policies|min|minimum|max|maximum|len|length|age|days|must|required|complex|complexity|stored|reversibly|expires?|expired|expiry|expiration|never|last|changed?|renewal|count|set|at|attr|attribute|domain|status|enabled|disabled|allowed)$`)
)

var placeholders = strings.NewReplacer(RemovedByRelay, " ", RemovedByServer, " ")

// words are the words of a name, in lower case. A placeholder in it says nothing about the field.
func words(name string) []string {
	name = fortiToken.ReplaceAllString(placeholders.Replace(name), " fortitoken ")
	return strings.FieldsFunc(strings.ToLower(camelCase.ReplaceAllString(name, "$1$3 $2$4")), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
}

// Field reports whether a field with this name holds a secret.
func Field(name string) bool {
	all := words(name)
	joined := strings.Join(all, "")
	for len(all) > 1 && strings.Trim(all[len(all)-1], "0123456789") == "" { // "password_2"
		all = all[:len(all)-1]
	}
	if len(all) == 0 || len(all) > 1 && about.MatchString(all[len(all)-1]) || otherName.MatchString(joined) {
		return false
	}
	last := all[len(all)-1]
	all = slices.DeleteFunc(all, otherWord.MatchString)
	if slices.ContainsFunc(all, word.MatchString) {
		return true
	}
	joined = strings.Join(all, "")
	// Any other kind of key counts, as in "consumer_key", but not "key" on its own.
	key := strings.HasSuffix(last, "key") || strings.HasSuffix(last, "keys")
	return key && (len(all) > 1 || !otherKey.MatchString(last)) || holds(joined, password) || holds(joined, others)
}

func holds(s string, parts []string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(s, p) })
}

// form is one way a secret looks.
type form struct {
	// One of these stands in every text with this form. fold ignores the case. Looking for them
	// first is much faster.
	has  []string
	fold bool
	find func(text string) [][2]int // where the secrets are
}

// like finds the second group of a pattern, if ok says so. The first group is what stands before.
func like(pattern string, ok func(secret string) bool) func(string) [][2]int {
	re := regexp.MustCompile(pattern)
	return func(text string) (found [][2]int) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if ok == nil || ok(text[m[4]:m[5]]) {
				found = append(found, [2]int{m[4], m[5]})
			}
		}
		return found
	}
}

const start = `((?:^|[^A-Za-z0-9]|%[0-9A-Fa-f]{2}))` // a word begins, also in an address

var forms = []form{
	{[]string{"ENC"}, false, like(start+`(ENC[\s:="']+[A-Za-z0-9+/=]{16,})`, nil)},                              // FortiOS encrypted secret
	{[]string{"ENC"}, false, like(`^(\s*)(ENC[\s:="']+[A-Za-z0-9+/=]{8,})`, nil)},                               // the same alone, where a shorter one counts
	{[]string{"-----BEGIN"}, false, like(`(?s)()(-----BEGIN\s[A-Z\s]*PRIVATE\s+KEY(?:\s+BLOCK)?-----.*)`, nil)}, // PEM private key
	{[]string{"bearer"}, true, like(`(?i)`+start+`(bearer\s+[a-z0-9._~+/=-]{20,})`, nil)},                       // bearer token
	{[]string{"bearer"}, true, like(`(?i)^(\s*)(bearer\s+[a-z0-9._~+/=-]{16,}\s*)$`, nil)},                      // the same alone
	{[]string{"bearer"}, true, like(`(?i)`+start+`(bearer\s+[a-z0-9._~+/=-]{8,})`, func(s string) bool { return random(s[len("bearer"):], 16) })},
	{[]string{"token"}, true, like(`(?i)`+start+`(token\s+[a-z0-9_]{20,})`, func(s string) bool { return strings.ContainsFunc(s, unicode.IsDigit) })}, // the same, as GitHub writes it
	{[]string{"basic"}, true, like(`(?i)`+start+`(basic\s+[a-z0-9+/=_-]{4,})`, basic)},                                                                // name and password of a web request
	{[]string{"gh", "github_pat_", "glpat-", "xox"}, false, like(start+`((?:gh[a-z]_|github_pat_|glpat-|xox[a-z]-)[A-Za-z0-9_-]{16,})`, nil)},         // GitHub, GitLab, Slack
	{[]string{"AKIA", "ASIA"}, false, like(start+`((?:AKIA|ASIA)[A-Z0-9]{16,})`, nil)},                                                                // AWS
	{[]string{"sk-"}, false, like(start+`(sk-[A-Za-z0-9_-]{16,})`, func(s string) bool { return random(s[3:], 16) })},                                 // OpenAI, Anthropic and others
	{[]string{"eyJ"}, false, like(start+`(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){1,3})`, nil)},                                      // a signed or encrypted token (JWT)
	{[]string{"://"}, false, inAddress}, // https://user:password@host
}

var (
	userName = regexp.MustCompile(`^[^\s/?#:"'<>,\[\]]*:`)
	// Digits right before the "@" are a password, not a port.
	port = regexp.MustCompile(`^[0-9]{1,5}[/?#,;"'<>()\[\]{}&|\\]`)
)

// inAddress finds passwords in addresses. A password can hold "/" and "@", so the last "@" before
// a space or the next address ends it.
func inAddress(text string) (found [][2]int) {
	const slashes = "://"
	for at := strings.Index(text, slashes); at >= 0; {
		at += len(slashes)
		end, next := len(text), -1
		if n := strings.Index(text[at:], slashes); n >= 0 {
			end, next = at+n, at+n
		}
		if n := strings.IndexFunc(text[at:end], unicode.IsSpace); n >= 0 {
			end = at + n
		}
		if user := len(userName.FindString(text[at:end])); user > 0 {
			if last := strings.LastIndexByte(text[at+user:end], '@'); last > 0 && !port.MatchString(text[at+user:at+user+last]) {
				found = append(found, [2]int{at + user, at + user + last})
			}
		}
		at = next
	}
	return found
}

// possible is a quick look whether the form can be in the text. lower is the text in lower case.
func (f form) possible(text, lower string) bool {
	if f.fold {
		text = lower
	}
	return slices.ContainsFunc(f.has, func(h string) bool { return strings.Contains(text, h) })
}

// random reports whether a text looks made by a machine: one long piece, or digits next to
// letters of both kinds. "sk-bratislava-office-1" is a name.
func random(s string, long int) bool {
	s = strings.TrimSpace(s)
	if slices.ContainsFunc(separators.Split(s, -1), func(p string) bool { return len(p) >= long }) {
		return true
	}
	return strings.ContainsFunc(s, unicode.IsDigit) && strings.ContainsFunc(s, unicode.IsUpper) && strings.ContainsFunc(s, unicode.IsLower)
}

// basic reports whether this is a name and a password, and not a word that can be read as one.
func basic(s string) bool {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(strings.TrimSpace(s[len("basic"):]), "="))
	b, err := base64.RawStdEncoding.DecodeString(s)
	name, _, both := strings.Cut(string(b), ":")
	return err == nil && both && name != "" && utf8.Valid(b) && !strings.ContainsFunc(string(b), func(r rune) bool { return !unicode.IsPrint(r) })
}

var (
	nameInText = regexp.MustCompile(`[\pL\pN_.-]+`)
	// "api key" and "community string" are one name in two words. "room key" is not.
	firstWord = regexp.MustCompile(`(?i)^(?:api|private|(?:pre-?)?shared|secret|encryption|auth|authentication|access|signing|master|client|snmp|community)$`)
	// These two words together are never anything else.
	sureWords  = regexp.MustCompile(`(?i)^(?:(?:pre-?)?shared keys?|snmp community)$`)
	secondWord = regexp.MustCompile(`(?i)^(?:keys?|material|string)$`)
	// What stands between a name and its value. The quotes can be escaped, as in JSON inside a text.
	equals = regexp.MustCompile(`^\\*["']?\s*=\s*\\*["']?`)
	colon  = regexp.MustCompile(`^\\*["']?\s*:\s*\\*["']?`)
	spaces = regexp.MustCompile(`^\s+`)
	scheme = regexp.MustCompile(`(?i)^(?:bearer|token|basic|digest|apikey)\s+`)
	// Values that are no secrets.
	harmless = regexp.MustCompile(`(?i)^(?:yes|no|none|null|true|false|on|off|enabled?|disabled?|required|optional|expired|unknown|not set)?$`)
	numbers  = regexp.MustCompile(`^[0-9]{3,12}$`)
	routes   = regexp.MustCompile(`^[0-9]{1,5}:[0-9]{1,5}$`) // a community of BGP
	serial   = regexp.MustCompile(`^FTK[A-Z0-9]{8,16}$`)     // of a FortiToken
)

// A colon stands before a value, as in "admin-password: x", and also behind the name of a thing:
// "Policy secret-server: allows web", "https://vault-secrets:8443". So before a colon a name
// counts for sure only when it ends like the name of a field.
var (
	fieldEnd = regexp.MustCompile(`(?:passwor[dt]e?s?|passwds?|passphrases?|passcodes?|kennwort|secrets?|psks?|pwds?)$`)
	// These are the end of a field when another word stands before them.
	fieldEnds = regexp.MustCompile(`(?:tokens?|credentials?|community|authorization|cookies?|keymaterial|keys?)$`)
	fieldWord = regexp.MustCompile(`^(?:pass|pw|creds?)$`)
	which     = regexp.MustCompile(`^(?:[0-9]+|old|new|current|plain|text|cleartext|hash|hashed|enc|encrypted|value|hex|base64|confirm|confirmation|again|repeat|backup|primary|secondary)$`)

	hostStart = regexp.MustCompile(`//(?:[^\s/?#]*@)?$`) // an address up to the name of the computer
	pathStart = regexp.MustCompile(`^["'(]*[~.]*/`)      // a file
	hasPort   = regexp.MustCompile(`^:[0-9]{1,5}(?:$|[^\pL\pN@])`)
	dialed    = regexp.MustCompile(`^(?:tcp|udp)[46]?$|^lookup$`) // as Go's own errors name a computer
	thing     = regexp.MustCompile(`(?i)^(?:policy|rule|interface|zone|fortigate|directory)$`)
)

// endsLikeField reports whether these words are the name of a field, such as "wifi password 2",
// and not of a thing, such as "password manager".
func endsLikeField(parts []string) bool {
	for len(parts) > 1 && which.MatchString(parts[len(parts)-1]) {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return false
	}
	last := strings.TrimRight(parts[len(parts)-1], "0123456789")
	return fieldEnd.MatchString(last) || len(parts) > 1 && (fieldEnds.MatchString(last) || fieldWord.MatchString(last))
}

// computerOrFile reports whether the name at s[begin:end], with a colon behind it, is that of a
// computer or a file.
func computerOrFile(s, before string, begin, end int) bool {
	name, rest := s[begin:end], s[end:min(len(s), end+8)]
	run := s[max(0, begin-200):begin]
	run = run[strings.LastIndexFunc(run, unicode.IsSpace)+1:]
	switch {
	case hasPort.MatchString(rest) && (hostStart.MatchString(run) || run == "" && dialed.MatchString(before)):
		return true
	case strings.HasPrefix(rest, ": ") && (pathStart.MatchString(run) || run == "" && before == "lookup"):
		return true
	}
	return host(name)
}

// named returns where a secret begins that stands behind its name: "psksecret=x",
// "adminPassword: x", "<password>x", or "set password x" as firewalls write it. -1 means there
// is none.
func named(s string) int {
	before, from := "", 0
	for _, at := range nameInText.FindAllStringIndex(s, -1) {
		if value := valueOf(s, before, from, at[0], at[1]); value >= 0 {
			return value
		}
		before, from = s[at[0]:at[1]], at[1]
	}
	return -1
}

// valueOf returns where the secret begins that belongs to the name s[begin:end], or -1. before is
// the word before the name and ends at from.
func valueOf(s, before string, from, begin, end int) int {
	name, rest := s[begin:end], s[end:]
	follows := strings.TrimSpace(s[from:begin]) == "" // on the word before
	set := follows && strings.EqualFold(before, "set")
	// Most words have no value behind them, and looking at a name takes a while.
	const near = 100
	next := strings.TrimLeftFunc(rest[:min(len(rest), near)], func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`"'\`, r) })
	if !set && (next == "" && len(rest) <= near || next != "" && !strings.ContainsRune("=:>", rune(next[0]))) {
		return -1
	}
	// sure says that nothing but a secret stands behind this name. The other names are also
	// ordinary words: "Community: Guests".
	parts := words(name)
	sure, quoted := holds(strings.Join(parts, ""), password) || len(parts) > 1, rest != "" && strings.ContainsRune(`"'\`, rune(rest[0]))
	if strings.HasPrefix(rest, ":") {
		if computerOrFile(s, before, begin, end) {
			return -1
		}
		sure = endsLikeField(parts) && (len(parts) == 1 || !follows || !thing.MatchString(before))
	}
	if !Field(name) {
		if !follows || !firstWord.MatchString(before) || !secondWord.MatchString(name) {
			return -1
		}
		sure = false
	}
	sure = sure || follows && sureWords.MatchString(before+" "+name)
	gap, isSet := equals.FindString(rest), false
	switch {
	case gap != "":
		sure = true
	case colon.MatchString(rest):
		gap, sure = colon.FindString(rest), sure || quoted
	case begin > 0 && s[begin-1] == '<' && strings.HasPrefix(rest, ">"):
		gap, sure = ">", true
	case set:
		gap, isSet = spaces.FindString(rest), true
	}
	if gap == "" {
		return -1
	}
	value := rest[len(gap):]
	if value == "" || value[0] == '<' && gap == ">" || strings.HasPrefix(value, RemovedByRelay) || strings.HasPrefix(value, RemovedByServer) {
		return -1
	}
	const enough = 300 // no ordinary word is that long
	line, _, _ := strings.Cut(value[:min(len(value), enough)], "\n")
	word := firstOf(line)
	pin := len(parts) > 0 && parts[len(parts)-1] == "pin"
	alone := len(strings.TrimSpace(line)) <= len(word)+2 // but for quotes
	switch {
	case harmless.MatchString(word) && (alone || !isSet) || harmless.MatchString(strings.Trim(strings.TrimSpace(line), `"'.,;`)):
		return -1
	case pin && !numbers.MatchString(word), strings.HasSuffix(strings.ToLower(name), "community") && routes.MatchString(word), serial.MatchString(word) && holds(strings.Join(parts, ""), others[:1]):
		return -1
	case isSet && !quotedValue(line) && (!alone || about.MatchString(strings.ToLower(word))) && !mixed(word):
		return -1
	case !isSet && !sure && !pin && !mixed(firstOf(scheme.ReplaceAllString(line, ""))) && (!alone || len(word) < 20):
		return -1
	}
	return end + len(gap)
}

// host reports whether a name with a secret's word in it is the name of a computer or a file, such
// as "secrets.example.com". In "client.secret" the secret stands at the end.
func host(name string) bool {
	name = strings.TrimRight(name, ".")
	last := strings.LastIndexByte(name, '.')
	return last > 0 && !Field(name[last+1:])
}

func quotedValue(s string) bool { return s != "" && (s[0] == '"' || s[0] == '\'') }

// firstOf is the first word of a value, without the quotes and signs around it.
func firstOf(s string) string {
	s = strings.TrimSpace(s)
	if end := strings.IndexFunc(s, unicode.IsSpace); end >= 0 {
		s = s[:end]
	}
	return strings.Trim(s, `"',;)}]\`)
}

// mixed reports whether a word is not an ordinary one: it holds a digit, or a machine made it.
func mixed(w string) bool {
	return len(w) >= 6 && strings.ContainsFunc(w, unicode.IsDigit) || random(w, 20)
}

// In reports whether a text holds a secret.
func In(text string) bool {
	if named(text) >= 0 {
		return true
	}
	lower := strings.ToLower(text)
	return slices.ContainsFunc(forms, func(f form) bool { return f.possible(text, lower) && len(f.find(text)) > 0 })
}

// Hide puts a placeholder in the place of each secret in a text. After a name like "password="
// everything goes, because nobody can tell where a password ends.
func Hide(text, placeholder string) string {
	rest := ""
	if at := named(text); at >= 0 {
		text, rest = text[:at], placeholder
	}
	for _, f := range forms {
		if !f.possible(text, strings.ToLower(text)) {
			continue
		}
		var out strings.Builder
		from := 0
		for _, at := range f.find(text) {
			out.WriteString(text[from:at[0]] + placeholder)
			from = at[1]
		}
		text = out.String() + text[from:]
	}
	return text + rest
}
