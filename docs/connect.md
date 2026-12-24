# Connect the relay to a Besfort server

The relay opens one outgoing HTTPS connection to your Besfort server and keeps it.
You open no port. The relay's key is made on this computer and never leaves it.

The server's page can show your devices: once a minute the relay checks them and tells the server
their name, address, firmware version and whether they answer. Their credentials stay with the relay.

## 1. Connect

Set up your devices first ([FortiGate](fortigate-setup.md)). On Windows and macOS,
`besfort check` must work; on Linux you run it in step 2. On Windows, do everything on this page
in a terminal opened with "Run as administrator", also storing the device tokens.
On the server, add a relay. It shows a command with a code that works once:

```sh
besfort connect https://besfort.example.com CODE
```

| Option | What it does |
|---|---|
| `--name NAME` | the name people see on the server, otherwise the name of this computer |
| `--ca-file FILE` | your own certificate authority (PEM), if the server's certificate comes from one |

The certificate is always checked. Behind a proxy, set `HTTPS_PROXY` for this command
and for the service.

| System | Where the relay's key is kept | Run `connect` as |
|---|---|---|
| Linux | systemd credential, encrypted (`/etc/credstore.encrypted`) | root |
| Windows | encrypted file (DPAPI) that only Administrators and the service can open | Administrator |
| macOS | your keychain | yourself |

## 2. Keep it running

`besfort run` stays connected until you stop it, and comes back by itself after a cut.

### Linux

Needs systemd 251 or newer. Copy the program to `/usr/local/bin/besfort` and
[besfort.service](../service/besfort.service) to `/etc/systemd/system/`. Then give the
service its own user, which can read the config and nothing else:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin besfort
chown -R root:besfort /etc/besfort
chmod 750 /etc/besfort
chmod 2750 /etc/besfort/relay
chmod 640 /etc/besfort/relay/*.json
```

In `config.json` set `"audit_file": "/var/lib/besfort/audit.jsonl"`, the only place the
service can write to. A certificate file must be readable for the group `besfort`.

Tell the service which device tokens it may read. Run `systemctl edit besfort` and write this
between the two comments at the top, with one `LoadCredentialEncrypted` line for each token:

```ini
[Service]
LoadCredentialEncrypted=NAME
```

Check the devices, with one `-p LoadCredentialEncrypted=NAME` for each device token. Only a
service can read them, so systemd starts the check:

```sh
systemd-run --pipe --wait -p User=besfort -p LoadCredentialEncrypted=NAME /usr/local/bin/besfort --config /etc/besfort/relay/config.json check
```

Then start the relay:

```sh
systemctl daemon-reload
systemctl enable --now besfort
besfort status
```

### Windows

Start `besfort run` with the Task Scheduler, in PowerShell as Administrator:

```powershell
$run = New-ScheduledTaskAction -Execute "C:\Program Files\Besfort\besfort.exe" -Argument "run"
$start = (New-ScheduledTaskTrigger -AtStartup),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
$who = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount
$how = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0
Register-ScheduledTask -TaskName "Besfort relay" -Action $run -Trigger $start -Principal $who -Settings $how
Start-ScheduledTask -TaskName "Besfort relay"
```

If the relay ever ends, Windows starts it again within five minutes. While it runs, nothing happens.

## 3. Look, move, disconnect

- `besfort status` says whether the relay is connected and since when.
- On Windows the relay may say that other people could read its key. An older version stored it that
  way. Then disconnect it, remove it on the server too, and connect it again.
- `besfort disconnect` deletes the key and forgets the server. Remove the relay on the server too.
- To move to another server, disconnect and connect again, then restart the service.

If the server removed the relay, `besfort run` ends and says so. Connect it with a new code.

## 4. Remove it from Linux

Do this as root. First stop the relay:

```sh
besfort disconnect
systemctl disable --now besfort
```

Now the record of all calls is complete. To keep it, copy `/var/lib/besfort/audit.jsonl` to another
folder, because the next commands delete it:

```sh
rm -r /etc/systemd/system/besfort.service /etc/systemd/system/besfort.service.d
systemctl daemon-reload
rm -r /usr/local/bin/besfort /etc/besfort/relay /var/lib/besfort
rmdir /etc/besfort
userdel besfort
```

The device tokens are still there. Delete the file of each one, with the NAME from step 2:

```sh
rm /etc/credstore.encrypted/NAME
```

Remove the relay on the server too, and delete the API admin on each FortiGate.

## What was tried

On Ubuntu 26.04, with encrypted systemd credentials and a FortiGate virtual machine (7.4.14): the
service, `connect`, `check`, `run` and `status`. `disconnect` was tried with a simulated FortiGate.
Not tried: step 4 as a whole, and everything on Windows and macOS. If a step doesn't work, please
[open an issue](https://github.com/besfort-ai/relay/issues).
