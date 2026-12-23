# Besfort relay

Connects AI assistants to the devices on your network. Credentials never leave it.

![An AI assistant asks what to fix on a FortiGate and gets an answer. When it should change something, the relay refuses. Both calls are in the audit file, and a command checks it.](docs/how-it-works.svg)

- Works with Claude Desktop, Claude Code and other MCP clients, local models too
- Read-only: it cannot change your devices
- Reviews your FortiGate rules with [10 checks](docs/checks.md), and says for each finding why it matters and what to do
- Writes every call to a local audit file, and counts denied ones above 20 a minute
- Runs on its own, or connected to a [Besfort server](docs/connect.md), so that people can ask from other computers

Early version. Supported devices: FortiGate, [tried on a real one](docs/real-device-tests.md) with FortiOS 7.4.14.

## Install

Needs Go 1.27.5 or newer.

```sh
go install github.com/besfort-ai/relay/cmd/besfort@latest
```

## Use

```sh
besfort init                                  # writes an example config
besfort fingerprint https://192.168.1.99      # compare with the FortiGate GUI
# edit the config: url and pin_sha256
besfort secret set keychain:fortigate-fw1     # paste the API token
besfort check
besfort review                                # the firewall review
```

- [Set up the FortiGate](docs/fortigate-setup.md)
- [Connect your AI client](docs/claude-desktop.md)
- [Connect the relay to a Besfort server](docs/connect.md)
- [Tools](docs/tools.md) and [checks](docs/checks.md)
- [Threat model](docs/threat-model.md)

No FortiGate? Run a mock: `go run ./cmd/mock-fortios`

## Build

```sh
make fast    # build, vet, short tests
make check   # everything
```

## Licence

MIT, see [LICENSE](LICENSE). `pkg/sdk` and `internal/mcpserver` are under Apache-2.0.
The [Besfort name and logo](TRADEMARKS.md) are not included.
[Contributing](CONTRIBUTING.md), [security reports](SECURITY.md), [third-party licences](THIRD_PARTY_NOTICES).

FortiGate and FortiOS are trademarks of Fortinet, Inc. This project is not affiliated with or endorsed by Fortinet.
