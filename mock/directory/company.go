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

// RecycleBin is the object that says whether the recycle bin is on.
const RecycleBin = "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration," + Base

// GroupDN is where a group of the company stands.
func GroupDN(name string) string { return "CN=" + name + ",OU=Groups," + Base }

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

func (s *Server) group(dn string, rid uint32, kind int, description string) {
	s.add(dn, rid, "group", "group", "268435456", strings.TrimPrefix(strings.Split(dn, ",")[0], "CN="))
	s.Set(dn, "groupType", fmt.Sprint(kind))
	s.Set(dn, "description", description)
}

const (
	global      = -2147483646
	domainLocal = -2147483644
)

func (s *Server) fill(people int) {
	s.Set("", "objectClass", "top")
	s.Set("", "defaultNamingContext", Base)
	s.Set("", "configurationNamingContext", "CN=Configuration,"+Base)
	s.Set("", "dnsHostName", "dc1.birkholm.example")
	s.Set("", "domainFunctionality", "7")
	for name, value := range map[string]string{
		"objectClass": "domainDNS", "name": "birkholm", "objectSid": SID(0), "minPwdLength": "12", "pwdHistoryLength": "24", "pwdProperties": "1",
		"maxPwdAge": "-77760000000000", "minPwdAge": "-864000000000", "lockoutThreshold": "10", "lockoutDuration": "-9000000000", "lockOutObservationWindow": "-9000000000", "ms-DS-MachineAccountQuota": "10",
	} {
		s.Set(Base, name, value)
	}

	s.Set(RecycleBin, "objectClass", "top", "msDS-OptionalFeature")

	// Person number i is disabled, never signed in and so on, depending on the number.
	department := map[string][]string{}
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
		name := Departments[i%len(Departments)]
		department[name] = append(department[name], dn)
	}

	users := "CN=Users," + Base
	builtin := "CN=Builtin," + Base
	s.group("CN=Domain Admins,"+users, 512, global, "Manages the domain")
	s.group("CN=Domain Users,"+users, 513, global, "All people")
	s.group("CN=Schema Admins,"+users, 518, global, "")
	s.group("CN=Enterprise Admins,"+users, 519, global, "")
	s.group("CN=Group Policy Creator Owners,"+users, 520, global, "")
	s.group("CN=Administrators,"+builtin, 544, domainLocal, "")
	s.group("CN=Account Operators,"+builtin, 548, domainLocal, "")
	s.group("CN=Server Operators,"+builtin, 549, domainLocal, "")
	s.group("CN=Print Operators,"+builtin, 550, domainLocal, "")
	s.group("CN=Backup Operators,"+builtin, 551, domainLocal, "")
	for i, name := range Departments {
		s.group(GroupDN(name), 2000+uint32(i), global, "Everybody in "+name)
		s.Set(GroupDN(name), "member", department[name]...)
	}
	// Three levels, and two groups that contain each other.
	s.group(GroupDN("Office"), 2101, global, "")
	s.Set(GroupDN("Office"), "member", GroupDN("Sales"), GroupDN("Finance"))
	s.group(GroupDN("Files Read"), 2102, domainLocal, "")
	s.Set(GroupDN("Files Read"), "member", GroupDN("Office"), GroupDN("Logistics"))
	s.group(GroupDN("Project North"), 2103, global, "")
	s.group(GroupDN("Project South"), 2104, global, "")
	s.Set(GroupDN("Project North"), "member", GroupDN("Project South"), UserDN(0))
	s.Set(GroupDN("Project South"), "member", GroupDN("Project North"), UserDN(1))
	// Who manages the domain: one person directly, two through a group, one as primary group.
	s.group(GroupDN("Server Team"), 2105, global, "")
	s.Set(GroupDN("Server Team"), "member", UserDN(5), UserDN(11))
	s.Set("CN=Domain Admins,"+users, "member", UserDN(2), GroupDN("Server Team"))
	s.Set(UserDN(14), "primaryGroupID", "512")
	s.Set("CN=Administrators,"+builtin, "member", "CN=Domain Admins,"+users, "CN=Enterprise Admins,"+users)
	s.Set("CN=Backup Operators,"+builtin, "member", UserDN(8), "CN=Eve Other,OU=Staff,DC=other,DC=example")

	// Members from outside: everybody who can sign in, and somebody of another domain.
	s.group("CN=Remote Desktop Users,"+builtin, 555, domainLocal, "")
	var outside []string
	for _, sid := range []string{"S-1-5-11", "S-1-5-21-1-2-3-1104"} {
		dn := "CN=" + sid + ",CN=ForeignSecurityPrincipals," + Base
		s.Set(dn, "objectClass", "top", "foreignSecurityPrincipal")
		s.Set(dn, "objectCategory", "foreignSecurityPrincipal")
		outside = append(outside, dn)
	}
	s.Set("CN=Remote Desktop Users,"+builtin, "member", outside...)

	systems := []string{"Windows 11 Enterprise", "Windows 11 Pro", "Windows Server 2022 Standard", "Windows 11 Pro", "Windows 7 Professional"}
	for i := range 25 {
		name := fmt.Sprintf("PC%02d", i)
		dn, flags, primary := "CN="+name+",CN=Computers,"+Base, "4096", "515"
		system := systems[i%len(systems)]
		if i == 0 {
			dn, name, flags, primary, system = "CN=DC1,OU=Domain Controllers,"+Base, "DC1", "532480", "516", "Windows Server 2025 Standard"
		}
		s.add(dn, 3000+uint32(i), "person organizationalPerson user computer", "computer", "805306369", name+"$")
		s.Set(dn, "dNSHostName", strings.ToLower(name)+".birkholm.example")
		s.Set(dn, "operatingSystem", system)
		version := "10.0 (26100)"
		if system == "Windows 11 Pro" {
			version = "10.0 (26200)"
		}
		s.Set(dn, "operatingSystemVersion", version)
		s.Set(dn, "userAccountControl", flags)
		s.Set(dn, "primaryGroupID", primary)
		s.Set(dn, "pwdLastSet", s.days(i))
		s.Set(dn, "lastLogon", "0")
		s.Set(dn, "lastLogonTimestamp", s.days(i*5))
	}
}

// Now is a fixed moment for tests, so that every search stays the same.
var Now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
