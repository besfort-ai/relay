# Review a FortiGate from its backup file

You don't need a key, a connection to the FortiGate or an AI for this. Save a
backup, run one command on your own computer, and read what to fix first.

## 1. Save the backup

On the FortiGate, click your name in the upper right corner, then
**Configuration > Backup**.

- **Backup to:** Local PC
- **File format:** FortiOS, not YAML
- **Password mask:** switch it on if your FortiGate offers it. The passwords
  are then not in the file, and the review doesn't need them.
- **Encryption:** off. The relay can't read an encrypted file.
- **Scope**, only with virtual domains (VDOMs): VDOM, and choose one.

[Fortinet's guide](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/702257/configuration-backups)
shows every step.

## 2. Run the review

```bash
besfort review --backup backup.conf
```

Add `--json` for a script. The exit code is 0 when there is a report, and 3
when the file could not be read completely. Then there is no report at all, and
the text says why.

## 3. Delete the file

A backup holds everything somebody needs to attack your network: password
hashes, VPN keys and certificates. Even with a password mask, it still shows
your whole network. Delete it when you are done, also from the downloads folder.

## What the relay does with the file

It reads the file and nothing more. It doesn't copy it, send it or write about
it in the audit file. It takes only the parts that the review needs: policies,
addresses, interfaces, zones, SD-WAN, services and schedules, and the host name. From a
setting of a policy it doesn't know, it takes the name and not the value.

The relay reads up to 32 MB, 20,000 policies, interfaces or other entries of one kind,
5,000 names in one line and 500,000 names in all lists together. No name or value may be longer than 4,096 bytes. With more
than that there is no report, and the text says which limit it was. Only for addresses
the review goes on without them, and says so if a policy needs them: it reads up to 50,000 objects
or groups of a kind, and 500,000 names in the groups. A review of
20,000 policies can take minutes. Ctrl-C stops it within seconds.

## What a backup can't show

The [checks](checks.md) and their texts are the same as for a connected
FortiGate. A backup shows the settings on the day it was saved. It doesn't show
how they are used, so these stand under "not checked":

- FGT-007, a policy has no hits
- FGT-008, a policy had no new connection for 90 days

FortiOS leaves out of a backup what has its default value. For those settings
the relay takes the defaults of FortiOS 7.4. Only for "match VIP" it knows that
the default was another one before 7.2.4. With another version the report says
that it is untested.

**Not in v0.1.0:** FGT-012, no rules for the passwords of the admins. For it, the relay also reads from the
file whether the password policy is on and for whom it counts. It takes no password. FortiOS has this policy on
by default since 7.6.5, and off before, and the relay knows that. The rules belong to the whole FortiGate, so
with the backup of a single VDOM this check stands under "not checked".
