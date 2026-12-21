# Threat model

One page. Scope: the relay as a local MCP server with read-only FortiGate tools.
The cloud connection gets its own section when it exists.

## What we protect

| Asset | Why it matters |
|---|---|
| FortiGate API token | Read access to the whole firewall config |
| Device config and state | Network layout, rules, VPN peers: useful to an attacker |
| The audit file | Proof of what the AI read, for the customer and auditors |
| The firewall itself | Must never change because of the relay |

## Trust boundaries

```mermaid
flowchart LR
  M[Model and AI client<br/>untrusted input] -->|tool calls| R[Relay]
  R -->|GET only| F[FortiGate<br/>output treated as untrusted]
  R --- S[(OS credential store)]
  R --> A[(Audit file)]
```

The model is not trusted: it can be steered by prompt injection. Device output is
not trusted either: a comment field can carry text written for the model.

## Threats and controls

| Threat | Control in code | Test |
|---|---|---|
| Model or injected text makes the relay change the firewall | Write tools refused at startup; HTTP transport allows only GET; read-only API profile on the device | `TestWritesFailClosed`, `TestOnlyGET` |
| Token leaks to the model or logs | Token only in OS store; config rejects unknown fields; errors never include the token; no token in URLs | `TestBadToken`, config tests |
| Secrets in device output reach the model | Guard removes `ENC` values, keys, passwords, PSKs, SNMP communities | `TestStripsSecrets` |
| Prompt injection through device text (comments, names) | Guard removes instruction-like text and tells the model it did | `TestRemovesInstructions`, `TestListAndCall` |
| Man in the middle between relay and FortiGate | Certificate pinned by SHA-256 or own CA; no skip-verify option; no proxy; no redirects | `TestPinMismatch`, `TestNoPinNoCA` |
| Model floods the device with calls | Rate limit (60 a minute), paging with a cap of 500 items, 32 MB read cap, result cap 256 KB | `TestRateLimit`, `TestToolsLargeConfigPaging` |
| Audit lines edited or deleted afterwards | Hash chain over RFC 8785 JSON; relay refuses to append to a broken chain; `audit verify` | `TestTamper` |
| Call runs without an audit line | Result withheld if the audit write fails | `TestNoAuditNoResult` |
| Malicious dependency | Few dependencies, all permissive licences, licence check and govulncheck in CI | CI |

## Known gaps (accepted for now)

- Someone with admin rights on the relay machine can read the token from the OS
  store and can delete the whole audit file. The chain proves edits, not deletion
  of the entire file. Once the cloud connection exists, it will upload
  audit events.
- Injection detection is a list of patterns, so it can be bypassed. The tools are
  read-only, so the worst case is a misleading explanation, not a change.
- Shadow detection compares object names, not IP ranges.
- The stdio path trusts the local user who starts the relay; there is no sign-in.
  That is the same trust as the AI client running as that user.
