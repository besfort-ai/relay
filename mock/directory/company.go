// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package directory

import (
	"fmt"
	"strings"
	"time"
)

// Secret stands in every attribute that nobody may read.
const Secret = "Planted-Kq7Zt2Wm9-Secret" // made up

// SecretAttributes hold passwords and keys in a real directory.
var SecretAttributes = []string{
	"unicodePwd", "dBCSPwd", "ntPwdHistory", "lmPwdHistory", "supplementalCredentials", "userPassword", "unixUserPassword",
	"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msFVE-RecoveryPassword", "msDS-ManagedPassword",
}

var (
	firstNames  = []string{"Anna", "Björn", "Clara", "David", "Eva", "Farid", "Greta", "Hanna", "Ivo", "Jana"}
	lastNames   = []string{"Albers", "Brandt", "Celik", "Dorn", "Ebert", "Frings", "Groß", "Haller", "Imhof", "Jansen", "Köhler"}
	Departments = []string{"Sales", "Finance", "Production", "Logistics", "Service", "IT"}
)

// UserDN is where person number i stands, counted from 0.
func UserDN(i int) string {
	return fmt.Sprintf("CN=%s %d,OU=%s,%s", personName(i), i, Departments[i%len(Departments)], Base)
}

func personName(i int) string {
	return firstNames[i%len(firstNames)] + " " + lastNames[i%len(lastNames)]
}

func (s *Server) days(n int) string { return FileTime(s.now.AddDate(0, 0, -n)) }

func (s *Server) add(dn string, rid uint32, class, category, account, name string) {
	s.Set(dn, "objectClass", append([]string{"top"}, strings.Fields(class)...)...)
	s.Set(dn, "objectCategory", category)
	s.Set(dn, "sAMAccountName", name)
	s.Set(dn, "sAMAccountType", account)
	s.Set(dn, "cn", strings.TrimPrefix(strings.Split(dn, ",")[0], "CN="))
	s.Set(dn, "objectSid", SID(rid))
	s.Set(dn, "whenCreated", s.now.AddDate(-2, 0, 0).Format("20060102150405.0Z"))
	for _, a := range SecretAttributes {
		s.Set(dn, a, Secret)
	}
}

func (s *Server) fill(people int) {
	s.Set("", "objectClass", "top")
	s.Set("", "defaultNamingContext", Base)
	s.Set("", "dnsHostName", "dc1.birkholm.example")
	s.Set("", "domainFunctionality", "7")
	for name, value := range map[string]string{
		"objectClass": "domainDNS", "name": "birkholm", "objectSid": SID(0), "minPwdLength": "12", "pwdHistoryLength": "24", "pwdProperties": "1",
		"maxPwdAge": "-77760000000000", "minPwdAge": "-864000000000", "lockoutThreshold": "10", "lockoutDuration": "-9000000000", "lockOutObservationWindow": "-9000000000",
	} {
		s.Set(Base, name, value)
	}

	// Person number i is disabled, never signed in and so on, depending on the number.
	for i := range people {
		dn := UserDN(i)
		s.add(dn, 5000+uint32(i), "person organizationalPerson user", "person", "805306368", fmt.Sprintf("user%d", i))
		s.Set(dn, "displayName", personName(i))
		s.Set(dn, "userPrincipalName", fmt.Sprintf("user%d@birkholm.example", i))
		s.Set(dn, "description", "Works in "+Departments[i%len(Departments)])
		s.Set(dn, "primaryGroupID", "513")
		flags, state, last := 512, 0, i%80
		if i%15 == 14 {
			flags |= 2
		}
		if i%30 == 7 {
			flags |= 0x10000
		}
		if i%60 == 5 {
			state = 0x10
		}
		if i%10 == 3 {
			last = 200
		}
		s.Set(dn, "userAccountControl", fmt.Sprint(flags))
		s.Set(dn, "msDS-User-Account-Control-Computed", fmt.Sprint(state))
		s.Set(dn, "pwdLastSet", s.days(i%60))
		s.Set(dn, "lastLogon", "0")
		if i%20 != 19 {
			s.Set(dn, "lastLogonTimestamp", s.days(last))
		}
	}
}

// Now is a fixed moment for tests, so that every search stays the same.
var Now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
