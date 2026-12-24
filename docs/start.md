# Start with the relay

From the download to the first answer. You need a FortiGate, an admin who may create an API key on it,
and a computer that reaches its admin page.

## 1. Download

Take the file for your system from the [latest release](https://github.com/besfort-ai/relay/releases/latest):

| System | File ends with |
|---|---|
| Windows | `windows-amd64.zip` (`windows-arm64.zip` for ARM) |
| Mac with an Apple chip | `macos-arm64.tar.gz` |
| Mac with an Intel chip | `macos-amd64.tar.gz` |
| Linux | `linux-amd64.tar.gz` (`linux-arm64.tar.gz` for ARM) |

In the commands on this page, `FILE` is the whole name of that file, for example `besfort-v0.1.0-windows-amd64.zip`.

Check that it is the file we built. With a current [GitHub CLI](https://cli.github.com) that you are signed in to, in
the folder of the download:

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

## 2. Unpack

**Windows,** in PowerShell opened with "Run as administrator". Put your own name for `YOU`, and `FOLDER` is the name of
the file without `.zip`:

```powershell
cd "C:\Users\YOU\Downloads"
Expand-Archive -Force FILE -DestinationPath .
New-Item -ItemType Directory -Force "C:\Program Files\Besfort"
Copy-Item .\FOLDER\besfort.exe "C:\Program Files\Besfort"
```

Close that window. For the next steps use a normal PowerShell, and write
`& "C:\Program Files\Besfort\besfort.exe"` wherever this page says `besfort`.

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
  [Open Anyway](https://support.apple.com/en-us/102445). Then run the command again.
- Windows: right-click the downloaded zip, choose Properties, tick Unblock, and do step 2 again.

## 3. Create a key on the FortiGate

The relay needs a REST API admin that can only read. The [FortiGate guide](fortigate-setup.md) shows both
parts, the profile (step 1) and the admin with its trusted host (step 2). The FortiGate shows the
key once, so leave that window open until step 5.

No key yet? You can [review a backup file](backup-review.md) first. That needs neither a key nor a connection
to the FortiGate.

## 4. Tell the relay about your FortiGate

Put the address of your FortiGate in place of `https://192.168.1.99`:

```sh
besfort init
besfort fingerprint https://192.168.1.99
```

`init` writes a config file and says where it is. `fingerprint` shows the SHA-256 of the FortiGate's
certificate. Compare it with the FortiGate itself: System > Settings says which certificate it uses,
and System > Certificates > View Details shows its fingerprint.

When both are the same, open the config file and change two lines:

- `url`: the address of your FortiGate
- `pin_sha256`: the fingerprint

## 5. Store the key and check

**macOS:** this asks for the key twice and puts it into your keychain.

```sh
besfort secret set keychain:fortigate-fw1
```

**Windows:** this asks for the key and stores it encrypted, for your account only.

```powershell
& "C:\Program Files\Besfort\besfort.exe" secret set dpapi:fortigate-fw1
```

**Linux:** a stored key can only be read by a service. To try the relay in a terminal, give it the key for
this session only. `besfort init` has set the config up for that. Run this, paste the key and press Enter. Nothing
appears while you paste:

```sh
read -rs FGT_KEY && export FGT_KEY
```

To keep it running on Linux, [connect it to a server](connect.md).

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

For Claude Code on macOS:

```sh
claude mcp add besfort -- /usr/local/bin/besfort mcp
```

For Claude Desktop, Windows and other clients, see [Connect an AI client](claude-desktop.md). Then ask:
"What should we fix first on our firewall?"

What the assistant reads goes to the company that runs its AI model, unless the model runs on your own computer.

## Remove it

1. Take it out of your AI client, for Claude Code with `claude mcp remove besfort`. Then delete the program: on macOS and
   Linux `sudo rm /usr/local/bin/besfort`, on Windows the folder `C:\Program Files\Besfort`.
2. Delete the folder `besfort` in the path that `init` named (on Windows `%LOCALAPPDATA%\Besfort`). It holds the
   config and, if you didn't move it, the audit file. Copy that one first if you want to keep it.
3. Delete the stored key. On Windows it was in the folder of step 2. On macOS, open Keychain Access and search
   for `besfort`.
4. Delete the API admin on the FortiGate.
