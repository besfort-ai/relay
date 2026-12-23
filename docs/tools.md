# Tools and checks

| Tool | Reads | Answers |
|---|---|---|
| `fortigate_list_devices` | relay config | Which FortiGates can I ask about? |
| `fortigate_get_system_status` | `monitor/system/status` | Model, hostname, firmware |
| `fortigate_list_interfaces` | `cmdb/system/interface` | Topology, roles, admin access per interface |
| `fortigate_list_policies` | `cmdb/firewall/policy` | The rule base, in evaluation order |
| `fortigate_get_policy_hits` | `monitor/firewall/policy` | Which rules are used, and when last |
| `fortigate_list_addresses` | `cmdb/firewall/address`, `addrgrp` | What the names in rules mean |
| `fortigate_list_services` | `cmdb/firewall.service/custom`, `group` | Which ports a service opens |
| `fortigate_list_vpn_tunnels` | `monitor/vpn/ipsec` | Which tunnels are down? |
| `fortigate_review_policies` | all of the above | The firewall review (below) |

The review runs in the relay, not in the model, so a small local model gives the
same findings as a large one.

The AI gets the findings in pages. Every page also says how many findings there
are in all, by severity and by kind, so nobody takes one page for the whole
picture. If a page is too large for the AI, it gets a short note instead that says
to ask for fewer. `besfort review` prints all findings at once, however many there are.

If an answer of the FortiGate is cut, holds no results, has fewer entries than the
FortiGate says it has, or is larger than 32 MB, there is no report but an error, and
`besfort review` ends with exit code 3. For interfaces the relay can't always tell when
some are missing, because the FortiGate's number may include those of other VDOMs. Hit
counters may be missing, all or some: then the report says for how many rules the use was not
checked, and doesn't call them unused. A FortiGate that sends no policies or no
interfaces at all, or has no interface with the role WAN, still gets a report. A note
in it says what was not checked and what to do.

The review looks for:

| Finding | Severity |
|---|---|
| Rule allows everything (source all, destination all, service ALL) | high, medium for outbound internet |
| RDP, SMB, SSH, Telnet or ALL open to the whole internet | high |
| Rule hidden by an earlier rule with the opposite action | high |
| Admin access (HTTP, Telnet) on an internet interface | high |
| Admin access (HTTPS, SSH, SNMP) on an internet interface | medium |
| Allowed traffic not logged | medium |
| Rule hidden by an earlier rule | medium |
| Internet traffic without security profiles | low |
| Rule with no hits, or unused for 90 days | low |
| Disabled rule | info |

## Safety rules in the code

- **Read-only, twice.** The relay refuses to load any tool marked as a write,
  and the FortiGate client's HTTP transport refuses every method except GET.
  Use a FortiGate API admin with a read-only profile as the third layer.
- **Credentials stay local.** Tokens live in the operating system's store
  (macOS Keychain, Windows DPAPI, systemd credentials). The config file only
  says where a token is; a token pasted into it is rejected.
- **Pinned device certificate.** The relay checks the FortiGate's certificate
  against a SHA-256 pin or your own CA. No "ignore certificate errors" switch.
- **Output guard.** Secrets (`ENC` values, keys, passwords) and text that looks
  like instructions to an AI are removed from every result. Error messages are
  checked for `ENC` values, private keys, tokens and such instructions. Both are
  size-capped. Invisible characters are removed from every text. The [threat model](threat-model.md) says what the guard can't
  recognize.
- **Audit or nothing.** Every call that reaches a tool is a line in a hash-chained audit file. If
  the line cannot be written, the result is withheld. A call that was canceled
  has a line too, with the outcome `canceled`. The decision `denied` says that the
  call never reached its tool. In one minute, 20 denied calls get their own line.
  The others are counted, and a line with `left_out` gives their number.
- **Rate limit.** 60 calls a minute by default.
