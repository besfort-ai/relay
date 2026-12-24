# OPNsense setup: an API key for the relay

**Not in v0.1.0.** To use this page now, [build the relay yourself](start.md#newer-than-the-release).

The relay reads OPNsense firewalls through their API, from version 26.7 on. It was tried with OPNsense
26.7.11 in a virtual machine, and with a simulated firewall made from the
[public source](https://github.com/opnsense/core). Nobody has used it on a firewall in real use yet.

**OPNsense has no key that can only read.** One with rights to read could also be used to do more. So:

- The relay itself only reads. It sends nothing but GET, and only to three addresses.
- The right "System: Deny config write" in step 1 makes OPNsense refuse changes to its settings with this key.
- Somebody who steals the key could still make the firewall load its saved settings again: the rules, the
  routes, and any interface, also the one to the internet. They could also read every setting of the
  interfaces, and that can be the password of an internet line. The relay leaves these settings out. Keep
  the key as safe as a password.

## 1. The user and the key

1. **System > Access > Groups:** make a group, for example `besfort-relay`, with these rights and no others:

   | Right | For |
   |---|---|
   | System: Deny config write | refuses changes with this key |
   | Lobby: Dashboard | name and version |
   | System: Gateways | gateways |
   | Status: Interfaces | interfaces |

   Put the address of the relay's computer into **Source Networks** of the group, with `/32` at the end. The
   rights then count only from there.

2. **System > Access > Users:** make a user for the relay, with a long random password that nobody needs.
   Put it into this group and into no other.
3. Make an API key for this user, on the same page. OPNsense gives you a file with `key=` and `secret=`,
   [only once](https://docs.opnsense.org/development/how-tos/api.html).

## 2. The certificate

OPNsense makes its own certificate. Pin it:

```sh
besfort fingerprint https://192.0.2.1
```

Compare the SHA-256 with the one your browser shows for the admin page, from a computer you trust. If the
firewall has a certificate from your own authority, use `ca_file` instead of `pin_sha256`.

## 3. The relay

```json
{
  "opnsense": [
    {
      "name": "edge",
      "url": "https://192.0.2.1",
      "user": "the key from the file, without key=",
      "credential": "dpapi:opnsense-edge",
      "pin_sha256": "..."
    }
  ]
}
```

Store the secret from the file, without `secret=`, on the relay machine. Then check, and delete the file:

```sh
besfort secret set dpapi:opnsense-edge      # Windows
besfort secret set keychain:opnsense-edge   # macOS
besfort check
```

On Linux with systemd it works as described for the [FortiGate](fortigate-setup.md#2-rest-api-admin). If your company
keeps its secrets in [OpenBao](openbao.md) or [Infisical](infisical.md), the relay can read this one from there.
The relay's computer has to reach the admin page of the firewall. A rule for this one computer is enough.

## Good to know

- `HTTP 403` names the right that is missing. `HTTP 401` means that the key, the secret or the user is wrong.

OPNsense is a trademark of Deciso B.V. This project is not affiliated with or endorsed by Deciso.
