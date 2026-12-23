# FortiGate setup: read-only API admin

The relay needs a REST API admin with a **read-only** profile. The steps below follow FortiOS 7.4.

## 1. Admin profile

System > Admin Profiles > Create New, name `besfort-read-only`:

| Area | Access |
|---|---|
| Security Fabric | None |
| FortiView | None |
| User & Device | None |
| Firewall | Read |
| Log & Report | None |
| Network | Read |
| System | Read |
| Security Profile | None |
| VPN | Read |
| WAN Opt & Cache | None |
| WiFi & Switch | None |

CLI:

```text
config system accprofile
    edit "besfort-read-only"
        set fwgrp read
        set netgrp read
        set sysgrp read
        set vpngrp read
    next
end
```

## 2. REST API admin

System > Administrators > Create New > REST API Admin:

- Username: `besfort`
- Administrator profile: `besfort-read-only`
- PKI group: off
- CORS: off
- **Trusted hosts: the IP address of the machine that runs the relay.** Required.
  A stolen token is then useless from anywhere else.
- Virtual domains: the VDOM to read (usually `root`)

FortiOS shows the token once. Store it on the relay machine right away:

```sh
besfort secret set keychain:fortigate-fw1   # macOS
besfort secret set dpapi:fortigate-fw1      # Windows, see below
besfort secret set systemd:fortigate-fw1    # Linux with systemd 251 or newer, as root
```

On Windows there are two places, and the terminal decides which one you use:

| The relay is started by | Store the token in |
|---|---|
| Claude Desktop, Claude Code or another program of yours | a normal terminal. Only you can read it |
| the [service](connect.md) | a terminal opened with "Run as administrator". Only Administrators and the service can read it |

If you use both, store it in both. The reference in the config stays the same.
Older versions stored tokens so that other people on the same computer could read them. Yours was
older if `besfort secret set` said nothing after you entered the token. Now it says "Stored for ..."
and for whom. In that case make a new token on the device, store it and delete the old one there. If
an old copy is still on the computer, the relay says where, and that an Administrator has to delete it.

On Linux the credential is only readable for a service with `LoadCredentialEncrypted=fortigate-fw1`
in its unit ([example](../service/besfort.service)).

## 3. Certificate

FortiGates usually present a self-signed certificate. Pin it:

```sh
besfort fingerprint https://192.168.1.99
```

Compare the SHA-256 with System > Certificates in the GUI, then put it in
`pin_sha256`. When the certificate changes (renewal, firmware upgrade), the relay
refuses to connect until you update the pin. If your FortiGate has a certificate
from your own CA, set `ca_file` instead.

## 4. Check

```sh
besfort check
```

When something is wrong, the text says what to look at. `HTTP 401` means the token
or trusted hosts are wrong. `HTTP 403` means the profile lacks read access to that
area. `HTTP 429` means that the FortiGate blocks the relay's address for a while. It
does that after three refused tries, then refuses the right key too, and
[each further block takes twice as long](https://community.fortinet.com/fortigate-3/technical-tip-administrative-lockout-durations-for-fortigate-api-users-191740).
So the relay tries a refused key only once more by itself, after 5 minutes. When the key is
right again, restart the relay. Too many requests also lead to `HTTP 429`.

Without the right for Network the FortiGate answers, but with wrong values, for example no
admin access on any interface. The relay passes none of them on and names the missing right.
The review still runs without the interfaces or the hit counters, and lists the checks it
could not do. `besfort check` reads only the status of the FortiGate, so it doesn't notice
such a gap. Hit counters reset when the
FortiGate restarts, so "no hits" findings right after a boot mean little. The
review says so.

### Certificate changed

If `check` fails with `certificate does not match the pinned SHA-256`, the relay
refuses to connect. That is the intended behavior. Do not just paste the new
value from the error.

1. Decide if the change is expected. A FortiGate-VM can regenerate its default
   self-signed admin certificate when it boots, so a restart is a common cause.
   On the FortiGate's own console (System > Certificates), look at the
   certificate's issuer and its valid-from date. A date that matches your
   restart is expected. If you did not change anything, stop and find out why.
2. Get the new value: `besfort fingerprint https://<your FortiGate>`.
   Compare it with the console.
3. Put it in `pin_sha256` in the config file and run `besfort check`.
   `init` does not re-pin: it only writes a new example file and refuses if one
   exists, so edit the file by hand.

Better, give the FortiGate a stable certificate: import one and set it as
`admin-server-cert`. Then the pin survives reboots. If it comes from your own
CA, use `ca_file` instead of a pin.

## What the relay never does

It sends only `GET` requests, never passes the token in a URL, never follows
redirects and never uses a proxy for device traffic.
