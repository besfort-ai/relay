# Checks

What the reviews look for. A check runs only when somebody asks for a review.
An ID never gets another meaning.

<!-- Made from the code by: make docs -->

## FortiGate

### FGT-001: A policy allows everything

- Severity: high
- Why it matters: Everything on one side can reach everything on the other side with any service, an infected computer too.
- What to do: Limit it to the sources, destinations and services that are really needed.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-002: An outbound policy allows every service to the internet

- Severity: medium
- Why it matters: Malware can send data out and get orders over any port. This is common in small offices, and still worth tightening.
- What to do: Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-003: A policy opens a risky service to the whole internet

- Severity: high
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time, and ALL includes them. One weak password or missing update lets somebody in.
- What to do: Put these services behind the VPN, or restrict the source to known addresses.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-004: A policy does not log allowed traffic

- Severity: medium
- Why it matters: After an incident nobody can see who reached what.
- What to do: Set Log allowed traffic to All sessions. Security events is enough only when the policy has security profiles, and then logs only what they find.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-005: Internet traffic is not inspected

- Severity: low
- Why it matters: Without a security profile the firewall looks at addresses and ports only, so it lets known malware and attacks through. And with a profile it sees what is inside encrypted traffic, such as HTTPS, only when the policy also has an SSL inspection profile that decrypts it, such as deep-inspection.
- What to do: Apply at least IPS and web filtering if the license includes them, together with an SSL inspection profile.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/889496/security-profiles)

### FGT-006: A policy is hidden by an earlier one

- Severity: medium, high when the earlier policy has the opposite action
- Why it matters: The policy never applies. Whoever reads or changes it thinks it does something, and it does nothing.
- What to do: Move it above the earlier policy, narrow the earlier one, or delete it.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-007: A policy has no hits

- Severity: low
- Why it matters: If it allows something, it is an opening that may not be needed. And every extra policy makes the list harder to check.
- What to do: Check whether it is still needed; disable it for a while before deleting.

### FGT-008: A policy was not used for 90 days

- Severity: low
- Why it matters: What it was made for may be gone. If it allows something, the opening is still there.
- What to do: Check whether it is still needed.

### FGT-009: A policy is disabled or has run out

- Severity: info
- Why it matters: It has no effect now, but it makes the list longer, and somebody can switch it on or change its dates by mistake.
- What to do: Delete it if nobody needs it, or note in its comment why it is kept.

### FGT-010: Admin access on an internet interface

- Severity: medium, high for HTTP and Telnet, because they send passwords unencrypted; HTTPS, SSH and SNMP stay medium
- Why it matters: Unless trusted hosts limit it, anybody on the internet can try passwords and known bugs on the firewall's own management.
- What to do: Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/555436/hardening)
