# Threat model

One page. Scope: the relay as a local MCP server with read-only FortiGate tools.
The [connection to a server](#connection-to-a-besfort-server) has its own section.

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
| Secrets in device output reach the model | Guard removes the values of fields named like a secret (password, PSK, API key, token, SNMP community), however the name is written, from results. From any text in results and errors it removes `ENC` values, PEM private keys, bearer tokens, signed tokens (JWT), keys of AWS, GitHub, GitLab, Slack and `sk-` keys, addresses with a password in them, and what stands behind a name, such as `password=...`, also from the names of fields. It removes invisible characters first, checks exactly what goes out, and nothing changes it afterwards | `TestStripsSecrets`, `TestSharedSecrets`, `TestText`, `TestOutputStaysTheSame`, `TestChecksFieldNames`, `TestOddDeviceText`, `TestBrokenHTTP`, `TestUnexpectedJSON`, `TestRefusedCertificate`, `TestFailedReviewIsChecked` |
| Prompt injection through device text (comments, names) | Guard removes instruction-like text and tells the model it did. When only a name in a sentence of the relay is the reason, it removes the name and says so in the same way | `TestRemovesInstructions`, `TestChecksFieldNames`, `TestErrorsPassTheGuard`, `TestUncheckableResult`, `TestListAndCall`, `TestReviewSaysWhatItLeftOut` |
| Man in the middle between relay and FortiGate | Certificate pinned by SHA-256 or own CA, with neither of them checked with the authorities the computer trusts; no skip-verify option; no proxy; no redirects | `TestPinMismatch`, `TestNoPinNoCA` |
| Model floods the device with calls | Rate limit (60 a minute), paging with a cap of 500 items, a cap for one answer of 32 MB, 50,000 entries, 300,000 objects and 1,500,000 values, no name of more than 1,000 bytes in a finding, result cap 256 KB, error messages cut at 2,000 bytes, a minute to look for secrets in one answer | `TestRateLimit`, `TestToolsLargeConfigPaging`, `TestIncompleteAnswer`, `TestTooMany`, `TestError`, `TestTheCheckHasALimit`, `TestVeryLongNames` |
| Audit lines edited, extended or deleted afterwards | Hash chain over RFC 8785 JSON; a line may hold nothing besides its event; relay refuses to append to a broken chain; `audit verify`. See the known gaps for what it cannot show | `TestTamper` |
| Call runs without an audit line | Result withheld if the audit write fails | `TestNoAuditNoResult` |
| Malicious dependency | Few dependencies, all permissive licences, licence check and govulncheck in CI | CI |
| Text from a device or its certificate steers the terminal of the person who runs `besfort` | `check`, `fingerprint` and `review` pass device text through the guard. No command that prints for people prints control characters; `mcp` speaks JSON to the AI client | `TestCheckOutputIsChecked`, `TestFingerprintOutputIsChecked`, `TestReviewOutputHasNoControls` |

## Connection to a Besfort server

`besfort connect` and `besfort run` connect the relay to a Besfort server
([guide](connect.md)). The relay opens the connection, so no port has to be opened on its network.

| Threat | Control in code | Test |
|---|---|---|
| Someone pretends to be the server | HTTPS with a checked certificate, TLS 1.2 or newer, no option to skip it, no redirects. Plain HTTP works only with a server on the same computer. The relay keeps its own copy of the certificate authority you name, so nobody can change it in your file later | `TestEnroll`, `TestConnectRunDisconnect` |
| Someone pretends to be the relay | Ed25519 key made on the relay; the private half never leaves it. The relay signs a fresh random challenge for every connection | `TestOnlyTheRightRelayGetsIn` |
| The relay's key leaks | It is kept where the device credentials are and never written to the config, the log or the terminal. No device gets it: a credential of a device can't have its name. `besfort disconnect` deletes it | `TestConnectRunDisconnect`, `TestDeviceDoesNotGetTheRelaysKey` |
| A one-time code is lost or shown to somebody else | The code goes out only after the certificate was checked, and only when this computer can keep the key | `TestConnectSparesTheCode` |
| A recorded answer is used again, or at another server | The challenge, the server's address and the relay's id are part of what is signed. The server takes its address from its settings, not from the request | `TestOnlyTheRightRelayGetsIn`, `TestARefusedRelayStopsAndSaysWhy` |
| A one-time code is used twice | The place that keeps the codes must use one up in a single step. That is up to the server, this package only passes the answer on | `TestEnroll` |
| A tool that changes something is offered or called | The relay does not start with one, and the server refuses a relay that offers one. Both ends refuse a call to a tool that was not offered or does not only read | `TestTheListOfTools`, `TestNothingThatWrites`, `TestOnlyOfferedToolsThatRead` |
| Broken, huge or endless messages | 4 KB before the relay is known, 72 KB to the relay, 2 MB to the server, 500 tools, 500 devices, 1 MB and 100 texts in a result. A message or a first request that does not end is cut off. A relay has one connection at a time: a new one ends the one before, and the relay's log says so | `TestBrokenMessages`, `TestBrokenAnswersEndTheCalls`, `TestSilence`, `TestManyEmptyEntriesTakeNoMemory`, `TestAnEndlessFirstRequest`, `TestARefusedConnectionEnds`, `TestARelayHasOneConnection`, `TestARelayHearsThatAnotherTookItsPlace`, `TestAConnectionThatHangsMakesRoom`, `FuzzParse` |
| Too many or endless calls | 16 calls at a time and 2 minutes for a call. Each end keeps these limits by itself. On the relay, a call counts until it has stopped and its result is sent | `TestTheRelayKeepsTheLimits`, `TestACallKeepsItsPlace`, `TestTheServerKeepsTheLimits` |
| An old call runs, or an old result arrives, after a cut | The relay cancels its calls when the connection ends and sends no late result. The server keeps no calls for later | `TestALostConnectionEndsTheCalls` |

A call from a server passes the same steps on the relay as a local one: rate limit, output guard and
audit line (`TestCallsFromAServerPassTheSameSteps`). A call that is canceled, or ends with the
connection, has an audit line too (`TestCanceledCallsAreInTheAuditFile`). So does one the relay
refuses, for example for a tool that it does not offer (`TestARefusedCallHasALine`), or with
arguments that are no clean JSON or too long for the line (`TestArgumentsAreCleanJSON`). At most 20
denied calls a minute get a line of their own, so that nobody can fill the disk with them. The last
of these lines says that the rest are only counted, and one more line gives the number
(`TestManyDeniedCalls`).

The audit file keeps the arguments of a call without the secrets that somebody put into them, by the
same rules as for results (`TestArguments`). When a tool crashes, the log says what kind of crash it
was and where, not its text, which could quote a device (`TestWhere`).

The audit line and the result say which device was asked, also when the caller left it out because
there is only one, and when the call fails (`TestTheRecordNamesTheDevice`). A call that concerns no
single device names none, and so does one the relay refuses.

The person and the connection in a call are what the server says, and so are they in the audit
line. They are no proof: who controls the server can name anyone. The relay checks and cuts these
texts like the name of a local AI client (`TestNamesFromAServerAreChecked`).

While it is connected, the relay checks its devices about once a minute and tells the server their name,
type, address and software version, since when each one answers or not, why it doesn't, and whether its version is a tested one. The reason is the text that an
AI client gets for the same error. It sends no credentials
and nothing else about a device. The checks are no calls, so they have no audit line. The texts pass the output guard
(`TestDevicesAndSinceWhen`, `TestABrokenListOfDevicesEndsTheConnection`).

A company proxy that opens HTTPS connections and signs them with its own certificate authority
can read and change what goes through, if the relay trusts that authority.

## Known gaps

- Someone with admin rights on the relay machine can read the token from the OS
  store. Whoever can write the audit file can delete it, cut off events at the end, or
  change it and compute all later hashes anew. `audit verify` does not notice that.
  If you need that proof, copy the file to another machine, or keep the number of
  events and the last hash there. Later, the event with that `seq` must still have that hash.
- The audit file has no limit. An AI client that keeps asking with the longest arguments adds about 500 MB
  a day. It can be several times as much with a higher `calls_per_minute`, or when many secrets in the
  arguments are replaced by a longer note. When the disk is full, the relay gives no more answers from devices.
- Injection detection is a list of patterns, so it can be bypassed. The tools are
  read-only, so the worst case is a misleading explanation, not a change.
- A field called just `key` stays, because it mostly holds the name or number of an entry.
- The guard knows a secret by its field name, by its form, or by a name in front of it, such as
  `password=...`, `psk: ...` or `set passwd ...`. Inside a text these look like ordinary words and
  are passed on:
  - a password in a sentence, as in "the password is hunter2" or `set password correct horse`, and
    one behind a word such as "on" or "none", as in `password: on hunter2`
  - an ordinary word behind a name that is also used for other things: `community: corpnet`,
    `token: corpnet`, `API key: corpnet`, `private key: corpnet`. It goes when it has 6 characters
    or more and one of them is a digit, when a machine seems to have made it, or behind a `=`
  - the same behind a name that doesn't end like that of a field, as in `password-manager: corpnet`,
    and behind the name of a policy, a rule, an interface, a zone or a device, as in
    `Policy vpn-psk: corpnet`
  - a number behind the name of a computer in an address, which is a port, as in
    `https://password:12345/`, and what follows the name of a file, as in `/etc/ipsec.secrets: x`
  - a bearer token under 20 characters that looks like a word with a number, as in
    `bearer abc123def456`
  - a password in an address that begins like a port, as in `https://user:1234/x@host`, or behind a
    user name with a comma or an apostrophe
  - what follows a name that reads like that of a computer, as in `secrets.example.com: hunter2`
  - an `ENC` value under 16 characters inside a longer text
- On Windows the relay asks who owns a file and who can change it. For a file on a share, the server of
  the share gives the answer, and a removable drive can come from another computer where somebody else is the
  Administrator. Keep the config and `ca_file` on a drive of the computer itself.
- The one-time code is an argument of `besfort connect`, so other users of the same computer can
  see it while the command runs. It works once and only for a few minutes.
- With a server at `http://localhost`, nothing proves to the relay that it is the server. Another user
  of the same computer could take its place while it is down, and call the read-only tools.
- Shadow detection compares object names, not IP ranges.
- The stdio path trusts the local user who starts the relay; there is no sign-in.
  That is the same trust as the AI client running as that user.
