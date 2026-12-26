# Start with the relay

From the download to the first answer. You need a FortiGate, an admin who may create an API key on it,
and a computer that reaches its admin page. For a [switch](switch-setup.md), an [OPNsense](opnsense-setup.md) or a
[domain](active-directory-setup.md), do steps 1 and 2 here and go on with its own guide. So it is with a
[UniFi console](unifi-setup.md) (not in v0.3.1). A
[Veeam backup server](veeam-setup.md) needs a newer relay than v0.3.1, and its guide says how to get it.

## 1. Download

Take the file for your system from the [latest release](https://github.com/besfort-ai/relay/releases/latest):

| System | File ends with |
|---|---|
| Windows | `windows-amd64.zip` (`windows-arm64.zip` for ARM) |
| Mac with an Apple chip | `macos-arm64.tar.gz` |
| Mac with an Intel chip | `macos-amd64.tar.gz` |
| Linux | `linux-amd64.tar.gz` (`linux-arm64.tar.gz` for ARM). There are [packages](linux-packages.md) too, `.deb` and `.rpm` |

In the commands on this page, `FILE` is the whole name of that file, for example `besfort-v0.3.1-windows-amd64.zip`.

Check that it is the file we built. With the [GitHub CLI](https://cli.github.com) in version 2.67 or
newer that you are signed in to, in the folder of the download:

```sh
gh attestation verify FILE --repo besfort-ai/relay
```

Without it, compare the SHA-256 of the file with the line in `SHA256SUMS` on the same page. In the folder of the download:

| System | Command |
|---|---|
| Windows (PowerShell) | `Get-FileHash FILE` |
| macOS | `shasum -a 256 FILE` |
| Linux | `sha256sum FILE` |

Windows shows capital letters, `SHA256SUMS` has small ones. That makes no difference. If Safari left a file that ends
with `.tar`, switch off "Open safe files after downloading" in its settings and download it again.

On a computer with Linux you can also [build the same file yourself](same-files.md) and compare.

## 2. Unpack

**Windows:** first right-click the zip, choose Properties, and tick Unblock if it is there. Windows marks files from the
internet, and stops programs with that mark.

Then open PowerShell with "Run as administrator". `YOU` is the account that downloaded the file, and `FOLDER` is the name
of the file without `.zip`:

```powershell
cd "C:\Users\YOU\Downloads"
Expand-Archive -Force FILE -DestinationPath .
New-Item -ItemType Directory -Force "C:\Program Files\Besfort"
Copy-Item .\FOLDER\besfort.exe "C:\Program Files\Besfort"
```

Close that window. For the next steps use a normal PowerShell, and write
`& "C:\Program Files\Besfort\besfort.exe"` wherever this page says `besfort`. The first command of step 4 is then:

```powershell
& "C:\Program Files\Besfort\besfort.exe" init
```

**macOS and Linux,** in the folder of the download. `FOLDER` is the name of the file without `.tar.gz`:

```sh
tar -xzf FILE
sudo mkdir -p /usr/local/bin
sudo install -m 755 FOLDER/besfort /usr/local/bin/besfort
besfort --version
```

The files for Windows and macOS have no signature from Microsoft or Apple, so both systems may stop
the first start. Check the file as in step 1 before you go on.

- macOS: open System Settings > Privacy & Security, scroll down and click
  [Open Anyway](https://support.apple.com/en-us/102445). Then run `besfort --version` again.
- Windows: did you tick Unblock before you unpacked the zip? If not, do it now, and then the whole step 2 again.

## 3. Create a key on the FortiGate

The relay needs a REST API admin that can only read. The [FortiGate guide](fortigate-setup.md) shows both
parts, the profile (step 1) and the admin with its trusted host (step 2). The FortiGate shows the
key once, so leave that window open until step 5.

No key yet? You can [review a backup file](backup-review.md) first. That needs neither a key nor a connection
to the FortiGate.

## 4. Tell the relay about your FortiGate

**On Linux, do this as your normal user,** not as root and without `sudo`. For root, `init` prepares the
[service](connect.md) instead, and the next steps don't fit.

Put the address of your FortiGate in place of `https://192.168.1.99`, the way you type it in the browser. If there is a port
in it, it belongs to it, as in `https://192.168.1.99:8443`:

```sh
besfort init
besfort fingerprint https://192.168.1.99
```

`init` writes a config file and says where it is. `fingerprint` shows the SHA-256 of the FortiGate's
certificate. Compare it with the FortiGate itself: System > Settings says which certificate it uses,
and System > Certificates > View Details shows its fingerprint.

When both are the same, open the config file:

| System | Command |
|---|---|
| Windows (PowerShell) | `notepad "$env:LOCALAPPDATA\Besfort\relay\config.json"` |
| macOS | `nano "$HOME/Library/Application Support/besfort/relay/config.json"` |
| Linux | `nano ~/.config/besfort/relay/config.json` |

Change two lines. The quotation marks and the commas stay as they are:

- `url`: the address of your FortiGate
- `pin_sha256`: the fingerprint, which is all that `fingerprint` shows behind `SHA-256:`, with the colons

In `nano`, Ctrl+O and Enter save the file, and Ctrl+X closes it.

## 5. Store the key and check

**macOS:** this asks for the key twice and puts it into your keychain.

```sh
besfort secret set keychain:fortigate-fw1
```

**Windows:** this asks for the key and stores it encrypted. Only programs that run as you can read it.

```powershell
& "C:\Program Files\Besfort\besfort.exe" secret set dpapi:fortigate-fw1
```

**Linux:** in a terminal, the relay takes the key from this terminal and stores it nowhere. So you enter it again in each new
one. Run this, paste the key and press Enter. Nothing appears while you paste:

```sh
read -rs FGT_KEY && export FGT_KEY
```

**Every program that you start from this terminal can read the key,** not only the relay. So use a terminal of its own
for `besfort check` and `besfort review`, and close it afterwards. While a program from it runs, your other programs can read
the key too.

To keep it running on Linux, set it up as a service and [connect it to a server](connect.md). The service has a stored key.

**Then, on every system:**

```sh
besfort check
```

`check` says `ok` with the model and firmware. If not, it says what to look at.
[More about errors](fortigate-setup.md#4-check)

## 6. See what to fix

```sh
besfort review
```

This runs on your computer, without any AI.

## 7. Ask your assistant

**First: who can read the key?** An assistant that runs commands on your computer, such as Claude Code or the Code tab of
Claude Desktop, runs them as you. What you can read, they can read:

- **macOS and Windows:** the store gives the key to every program that runs as you and asks for it. That is so since step 5,
  whether or not you add the relay to the assistant.
- **Linux:** a relay with [a user of its own](linux-ai-client.md) keeps the key away from your programs. Without that, every
  program that you start from the terminal with the key has it, and while one of them runs, your other programs can read it
  too.

The key can only read, and only from the address in its trusted host. But whoever has it reads the FortiGate past the relay:
nothing is hidden then, and nothing is written down.

If you don't want an assistant to be able to read the key, don't run it under the account that has the key. To stop here, close
the terminal and everything you started from it on Linux. On macOS and Windows, [delete the stored key](#remove-it).

**Then add the relay.**

- **Linux:** follow [the page for Linux](linux-ai-client.md). It takes some minutes more, and then the assistant can ask, but
  not read the key.
- **macOS,** for Claude Code:

  ```sh
  claude mcp add --scope user besfort -- /usr/local/bin/besfort mcp
  ```

Only a short try on Linux, with a key that the assistant may read? Then use the command for macOS, open a new terminal, enter
the key there as in step 5, and start `claude` in it.

For Claude Desktop, Windows and other clients, see [Connect an AI client](claude-desktop.md). Then ask:
"What should we fix first on our firewall?"

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

## Remove it

1. Take it out of your AI client, for Claude Code with `claude mcp remove besfort`. Then delete the program: on macOS and
   Linux `sudo rm /usr/local/bin/besfort`, on Windows the folder `C:\Program Files\Besfort`. The download and the
   unpacked folder hold a copy of it, so delete them too.
2. Delete the folder `besfort` in the path that `init` named (on Windows `%LOCALAPPDATA%\Besfort`). It holds the
   config and, if you didn't move it, the audit file. Copy that one first if you want to keep it.
3. Delete the stored key. On Windows it was in the folder of step 2. On macOS, open Keychain Access and search
   for `besfort`. On Linux nothing was stored: close the terminal.
4. Delete the API admin on the FortiGate.

## Newer than the release

The guides here are always the newest ones, so that corrections reach you. So some parts are about something that the newest
release, v0.3.1, doesn't have. Each of them begins with **Not in v0.3.1**. If you need one of them now, build the relay
yourself, with [Go](https://go.dev/dl/) 1.27.5 or newer:

```sh
go install github.com/besfort-ai/relay/cmd/besfort@main
```

This is the state of today and not a release. The program is in `~/go/bin`, on Windows in `%USERPROFILE%\go\bin`. Put it where
the downloaded one is, as in step 2. Without a path, `besfort --version` shows which one your terminal finds.
