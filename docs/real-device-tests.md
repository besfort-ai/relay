# Real-device tests

The test suite runs against a mock FortiOS API. This run checks the relay
against a real device as well.

| Date | Model | FortiOS | Client | Result |
|---|---|---|---|---|
| 21 Dec 2026 | FortiGate-VM | 7.4.14 | Claude Desktop on macOS | Pass |

What was tested: a read-only API admin and three test policies. All 9 tools
worked. The review found the 5 expected findings: an any-any accept rule (high),
logging off (medium), a shadowed policy (medium) and two policies with no hits
(low). The FortiGate refused write attempts with HTTP 403. A call to an unknown
write tool name was rejected at the MCP protocol level and never reached the
FortiGate. `audit verify` reported the file as intact.
