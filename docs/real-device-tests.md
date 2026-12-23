# Real-device tests

The test suite runs against a mock FortiOS API. This run checks the relay
against a real device as well.

| Date | Model | FortiOS | Client | Result |
|---|---|---|---|---|
| 21 Dec 2026 | FortiGate-VM | 7.4.14 | Claude Desktop on macOS | Pass |
| 23 Dec 2026 | FortiGate-VM | 7.4.14 | Claude Code through a Besfort server | Pass |

What was tested on 21 Dec: a read-only API admin and three test policies. All 9 tools
worked. The review found the 5 expected findings: an any-any accept rule (high),
logging off (medium), a shadowed policy (medium) and two policies with no hits
(low). The FortiGate refused write attempts with HTTP 403. A call to an unknown
write tool name was rejected at the MCP protocol level and never reached the
FortiGate. `audit verify` reported the file as intact.

On 23 Dec, all 9 tools gave the values that the FortiGate has, with three policies on it.
Nothing on it changed.

## Compare your own FortiGate

`compare-fortigate` reads your FortiGate itself, asks the relay the same, and says for every
field where the two differ. It uses the relay's config file and only reads.

```sh
go build ./cmd/besfort
go build ./cmd/compare-fortigate
./compare-fortigate -relay ./besfort -config config.json
```

It ends with exit code 1 when something differs, and 2 when it could not compare. What it prints comes from your FortiGate,
so look at it before you put it into an issue.
