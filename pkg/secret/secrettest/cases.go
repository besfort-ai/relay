// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package secrettest has the cases that everything using package secret is tested with. All
// values are made up.
package secrettest

// Value stands in each of Texts, in one piece. It must not be left.
const Value = "canary99Xyz"

// Fields are names of fields that hold a secret.
var Fields = []string{
	"password", "Passwort", "wlanKennwort", "passwd", "pass", "pass2", "new-pass", "user_pass", "userpass", "db_pass", "DBPass", "adminPass", "adminPassword", "admin-password", "ADMIN_PASSWD",
	"auth-pwd", "authPwd", "priv-pwd", "admin_pw", "adminPin", "passphrase", "wifiPassphrase", "psk", "wpa_psk", "WpaPsk", "psksecret", "preSharedKey", "pre-shared-key", "PreSharedKey",
	"sharedSecret", "shared_key", "sharedKeyHex", "radius_secret", "radiusSecret", "clientSecret", "client.secret", "client_secret", "snmpCommunity", "snmp_community", "community", "SNMPCommunity",
	"apiKey", "api-key", "API.KEY", "api_keys", "APIKey", "privateKey", "private-key", "ssh-key", "consumerKey", "x-functions-key", "authKey", "encryptionKey", "keyMaterial",
	"token", "accessToken", "api_token", "bearerToken", "authorization", "cookie", "sessionCookie", "credential", "credentials", "otp", "jwt", "ntPwdHistory",
	"teamkey", "commonKey", "monkey_password", "turkey-secret", "pin_shared_secret", "snapshotKey", "secretKey", "keys_password",
	"yubikey_pin", "securityKeyPin", "private_key_pin", "ssh_key_pin", "server_pin", "FortiTokenSecret", "fortitokensecret", "fortitoken_secret", "FortiTokenSeed", "fortitoken_key", "fortitoken_code", "activation-code",
	"psk_group_key", "wpa_psk_group_key", "secret_object_key", "secret_public_key", "auth_token_cache_key", "db_pass_public_key", "pin2-cache_key1", "creds_cache_key", "cert.pin2", "fortitokenspin", "FORTITOKENSPIN", "fortitokenspinHash", "FortiTokensSecretBypass", "FortiTokensOTP", "fortitokenscreds", "_gitlab_session", "CREDs", "appCREDs", "PSKs", "APIKEYs", "bypass_key", "compass_key",
	"registry_key", "docker_registry_key", "origin_key", "object_key", "wep_key1", "signing_key2", "key-string", "keyString", "password_set", "password_change", "client_secret_set",
}

// HarmlessFields are names that sound similar, or that are about passwords and hold none.
var HarmlessFields = []string{
	"name", "comment", "key", "keys", "key_id", "monkey", "keyboard", "public_key", "publicKey", "primaryKey", "sort_key", "groupKey", "foreign-key", "compass", "bypass", "surpass",
	"hit_count", "policy", "pinned", "mapping", "shipping", "spinner", "pin_sha256", "pinSHA256", "fingerprint_sha256", "serial", "uuid", "secretary", "passive", "passthrough", "authentication",
	"pwd_min_length", "pwd_max_age_days", "pwd_history_length", "pwd_must_be_complex", "pwd_stored_reversibly", "password-policy", "passwordExpires", "password_never_expires", "tokyo", "whiskey",
	"q_origin_key", "mkey", "password_last_set", "credential_expires_at", "tokenCount", "secret_age_days",
	"passwordless", "fortitoken", "FortiToken", "fortiToken", "FORTITOKENS", "cookie_domain", "password_attr", "certificate_pin", "Passwortrichtlinie",
	"public_key_pin", "tls_pin", "ssh-public-key1", "sort_key2", "key1", "hotkey2", "compass_public_key", "password_last_change", "pwd_must_change", "password_changed", "fortitoken_count", "fortitokenstatus", "FortiTokenİ", "encryption_key_length", "IDs", "interface", "code",
}

// Texts are texts with a secret inside.
var Texts = []string{
	"password=" + Value, "Password: " + Value, "password = a b " + Value, "Passwort: ab, " + Value, `"api_key": "` + Value + `"`, `{"secret":"` + Value + `"}`, "pwd='" + Value + "'", "DB_PASS=" + Value,
	"snmpCommunity=" + Value, "preSharedKey=" + Value, "adminPassword: " + Value, "clientSecret: " + Value, "sharedSecret=" + Value, "auth-pwd=" + Value, "API.KEY=" + Value, "api key: " + Value, "pre-shared key = " + Value, "private key: " + Value,
	"Community: " + Value, "token: " + Value, "set psksecret " + Value, `config user local set passwd "` + Value + `"`, "set community " + Value, "see https://fw/api?access_token=" + Value + "&vdom=root",
	"https://admin:" + Value + "@fw1/", "from https://admin:" + Value + "@fw1:8443/x to there", "https://admin:p@" + Value + "@fw1/", "https://admin:p/" + Value + "@fw1/", "ftp://:" + Value + "@files", "postgres://app:" + Value + "@db/x",
	"sk-" + Value + Value, "key sk-proj-" + Value + "_" + Value + " in use", "glpat-" + Value + Value, "(glpat-" + Value + "-" + Value + ")", "xoxb-" + Value + "-" + Value, "ghp_" + Value + Value, "x_ghu_" + Value + Value, "github_pat_" + Value + "_" + Value,
	"eyJhbGciOiJIUzI1NiJ9." + Value + "." + Value, "id eyJhbGciOiJIUzI1NiJ9." + Value + "." + Value + " ok", "Authorization: Bearer " + Value + Value, "bearer " + Value + " is old",
	"ENC " + Value + "AAAA==", "the PSK is ENC " + Value + "AAAAAAAA==", "ENC=" + Value + Value,
	"https://fw1:8443/login?next=https://admin:" + Value + "@fw2/", "https://fw1:443/,https://admin:" + Value + "@fw2/", `{"a":"https://fw1:443/","b":"https://admin:` + Value + `@fw2/"}`, "https://it@example.com:" + Value + "@fw1/",
	`{"preSharedKey": "` + Value + `", "name": "vpn1"}`, "snmpCommunity: " + Value + " on fw1", "apiKey: " + Value + " for the API", `{\"adminPassword\":\"` + Value + `\"}`, "<adminPassword>" + Value + "</adminPassword>", "community string: " + Value,
	"see /x?next=%3Dglpat-" + Value + Value, "PIN: 1234 " + Value, "Bearer " + Value + "-1b4d-4e6f-9a8b-1c2d3e4f5a6b", "eyJhbGciOiJkaXIifQ.." + Value + "." + Value + "." + Value, `set password "` + Value + ` two words"`,
	"https://<admin>:" + Value + "@fw1/", "https://[admin]:" + Value + "@fw1/", `https://"admin":` + Value + "@fw1/", "https://'admin':" + Value + "@fw1/", "redis://:12345/" + Value + "@cache:6379",
	"api keyValue: " + Value, "API keyValue=" + Value, "private keyData: " + Value, "encryption key_data=" + Value, "_gitlab_session=" + Value, "glhcat-" + Value + Value, "encryption keyHex=" + Value, `password\=` + Value, `password=\ ` + Value, `db.password\ = ` + Value, "key material: " + Value, "encryption key materials: " + Value, "password-change: " + Value,
	"adminPin=" + Value, "admin-pin: " + Value, "pin=" + Value, "user[password]=" + Value, `user["password"] = "` + Value + `"`, "user%5Bpassword%5D=" + Value, "?next=%2Flogin%3Fpassword%3D" + Value, "?next=%252Flogin%253Fpsk%253D" + Value, "?next=%2Flogin%3Fpin%3D" + Value, "?next=%252Flogin%253Fpin%253D" + Value, "?q=%7B%22password%22%3A%22" + Value + "%22%7D",
	`<password type="plain">` + Value + "</password>", "<x:password>" + Value + "</x:password>", "<password encrypted='no' id=\"1\">" + Value, "wep_key1=" + Value, "signing_key2=" + Value, "key-string=" + Value, "key string: " + Value, "xapp-1-" + Value + "-0123456789012-" + Value,
	"glrt-" + Value + Value, "glptt-" + Value + Value, "gloas-" + Value + Value, "gldt-" + Value + Value, "glrtr-" + Value + Value, "glcbt-64_" + Value + Value, "glft-" + Value + Value, "glimt-" + Value + Value, "glagent-" + Value + Value, "glwt-" + Value + Value, "glsoat-" + Value + Value, "glffct-" + Value + Value, "gljsrt-" + Value + Value,
	"AKIA" + "IOSFODNN7EXAMPLE_" + Value,
	"-----BEGIN " + "PRIVATE KEY-----\n" + Value, "x -----BEGIN RSA " + "PRIVATE KEY-----\n" + Value + "\n" + Value, "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + Value, "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n" + Value,
}

// Forms are secrets that don't hold Value, because their form has no place for it.
var Forms = []string{"AKIA" + "IOSFODNN7EXAMPLE", "rule for AKIA" + "IOSFODNN7EXAMPLE, old", "ASIA" + "IOSFODNN7EXAMPLE", "Basic YWRtaW46aHVudGVyMg==", "Authorization: basic YWRtaW46aHVudGVyMg",
	"snmpCommunity: corpnet", `{"preSharedKey":"correcthorse"}`, "password: hunter", "set password hunter", "Bearer 3f2a9c1e-7b4d-4e6f-9a8b-1c2d3e4f5a6b", "bearer abcdef0123456789", "PIN: 483920",
	"https://admin:1234@fw1/", "https://admin:12345@fw1:8443/", "see https://admin:0000@10.0.0.1/ now", "https://root:4711@192.168.1.99", "https://admin:1234@fw1/x?mail=it@example.com",
	"pre-shared key: correcthorse", "Preshared key: correcthorse", "shared key: correcthorse", "SNMP community: corpnet",
	"sent token 0123456789abcdef0123 to it", "set passwd hunter22 set status enable", "Authorization: Bearer hunter22", "Authorization: Digest hunter22",
	"admin-password: correct horse", "Wifi password: correcthorse", "password_old: correcthorse", "password2: correcthorse", "access_token: correcthorse", "db_pass: correcthorse", "user/password: correcthorse",
	"Policy password: correcthorse", "Policy vpn-psk: hunter22", "device password: correcthorse", "vault-secrets:hunter22", "https://psk:hunter@fw1/", "https://psk:12345@fw1/", "https://fw1/?password:12345",
	`set password "correct horse"`, `{"token":"corp"}`, "FortiToken: 483920", "password_fortitokens: corpnet", "pinFortiTokensOld: corpnet", "password_FortiTokensHash: corpnet", "pin-fortitokens: corpnet", "Community: abcdefghijklmnopqrstuvwx for all", "FortiToken code 483920", `{"pin":"483920","name":"x"}`, "https://portal.example/?pin=483920&user=x", "pin=483920;", "adminPin=hunter", `"fortitoken": "48392017"`, `{"community":"corp"}`, "client.secret: corp", `{"db.password.test":"corp"}`}

// HarmlessTexts are ordinary texts, as devices, people and the relay write them.
var HarmlessTexts = []string{
	"", "port1", "10.0.0.0/8", "2001:db8::1", "00:09:0f:aa:bb:cc", "policy 12 passes traffic", "wan1 to dmz: web servers", "Community: Guests", "Token ring: floor 2", "PIN pad", "Key: door 5", "name: office",
	"https://fw1.example/path", "https://fw1.example:8443/ng/firewall?mail=admin@example.com", "https://192.0.2.1:443", "https://user@fw1.example/", "Contact: it@example.com", "mailto:it@example.com", "sip:100@pbx.example",
	"FGT60FTK00000000", "FGVMEVTEST000001", "9dc4ea6e-fcd1-51f1-1a1e-e8a587698492", "SHA-256 3F:9A:11:C0:5E:77:21:AB:00:12:34:56:78:9A:BC:DE:F0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
	"sha256:3f9a11c05e7721ab00123456789abcdef0112233445566778899aabbccddeeff", "sk-bratislava-office-1", "sk-BRATISLAVA-OFFICE-1", "task-force-meeting-room-2", "desk-0123456789abcdef", "AKIAMA street", "bearer of bad news", "Basic inspection of all traffic", "basic connectivity",
	"token refused; check the API admin", "no API token", "the key is damaged: ask for a new one", "Reset your password after 90 days", "Set password policy for guests", "password policy: 12 characters", "public key 7", "sort key: name",
	"Tunnel with ENC AES256 and SHA256", "Tunnel with ENC: AES256, SHA256", "-----BEGIN CERTIFICATE-----", "version 7.4.14 build 2795", "Allow-HTTPS_to_branch-office_2", "2026-12-23T17:09:13Z", "eyJ is how such a token begins",
	"open file: no such file or directory", "The FortiGate refused the API key (HTTP 401).", "read token: the store is locked", "add the line LoadCredentialEncrypted=NAME to the service",
	"Basic Operations", "Basic Online Services", "Basic Options", "Basic Outlook access", "Token Server01", "Allow RSA Token Server-VLAN20", "token AuthServer01",
	"https://[2001:db8::1]/ng/firewall?mail=admin@example.com", "https://fw1:8443,it@example.com", "https://fw1:443/ and https://fw2:443/ from it@example.com",
	"Set password for guest WLAN", "Set password on first login", "Set key lifetime 86400", "set key exchange to IKEv2", "Set token lifetime to 5 minutes", "set password-attr userPassword",
	"with key=value", "policy key=5", "SSH key: 4096", "room key: 12", "hot key: F12", "certificate pin: 3F:9A:11:C0", "Pin: SHA256:3f9a11", "re-pin: it writes a new file", "passwordless: enabled", "Passwortrichtlinie: 12 Zeichen",
	"Portal https://password.example.com:8443/", "secrets.example.com:443", "password-manager.example.com:443", "lab: dial tcp password.example.com:636: connect: refused",
	"lab: dial tcp: lookup secrets.example.com:443: no such host", "lab: dial tcp: lookup secrets.example.com: no such host", "FortiToken: FTKMOB1234567890 for jsmith", "FortiTokens: 5", "fortitoken: FTKMOB1234567890",
	"https://vault-secrets:8200/", "https://token-server:8443/login", "https://passwords:8443/", "https://it@vault-secrets:8443/", "https://password.company.token:443/", "dial tcp secrets:443: connect: refused",
	"lab: dial tcp: lookup vault-secrets: no such host", "lab: dial tcp: lookup vault-secrets: i/o timeout", "lab: dial tcp: lookup vault-secrets:443: no such host", "open /etc/ipsec.secrets: permission denied",
	"Policy Secret-Server: allows any service", "Rule brennerpass-guests: allows all", "Allow-Password-Manager: HTTPS from LAN", "Policy vpn-psk: allows all", "Secret-Server: web", "token-server: up", "Brennerpass: closed",
	"fortigate fw-secret: GET /api/v2/cmdb: no answer", "fortigate fw-brennerpass: GET /api/v2/cmdb: no answer", "active directory dc-pw: the relay can't reach it",
	"Token: FTKMOB1234567890", "Tokens: FTKMOB1234567890, FTKMOB1234567891", "Hardware token: FTK2001234567890", "Forti-Token: FTKMOB1234567890", "Forti Token: FTKMOB1234567890", "forti_token: FTKMOB1234567890",
	"User must change password: yes", "password: none", "FortiToken 200", "FortiToken 1234567890", "encryption key_length=256", "auth key_type=rsa", "shared key-lifetime=3600", `<password type="x"></password><name>x</name>`, "password-set: yes", "/x?q=password%20policy&n=1", "<password/><name>x</name>", "<password/>none", `<password type="x"/>web1`, "<password></password><name>x</name>", "<b>PIN</b> pad", "<b class=x>Token ring</b>", "[password] of users", "100%pin 5", "global-administrators-of-branch-office", "glft-room", "http://[fe80::1]:8080/x?mail=it@example.com", "community=65001:100", "set community 65001:100",
}
