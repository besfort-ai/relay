# Checks

What the reviews look for. A check runs only when somebody asks for a review.
An ID never gets another meaning. "Why it matters" and "What to do" are the same words as in a report.

**Not in v0.1.0:** FGT-002 also counts policies for certain sources. FGT-001 and FGT-002 also count services that open every port only together, such as `ALL_TCP` with `ALL_UDP`. FGT-003 also says when a service is only for certain destinations. FGT-007 and FGT-008 also look at the traffic and at open sessions. FGT-011 is new. The report also asks about an interface that looks like a line to the internet but doesn't have the role WAN.

<!-- Made from the code by: make docs -->

## FortiGate

### FGT-001: A policy allows everything

- Severity: high
- Example: A policy from `lan` to `servers` with source `all`, destination `all`, service `ALL` and the action ACCEPT. An own address object that holds every address counts like `all`. Services of your own that open every TCP and UDP port together count like `ALL`.
- Why it matters: Everything on one side can reach everything on the other side with any service, an infected computer too.
- What to do: Limit it to the sources, destinations and services that are really needed.
- Where: Policy & Objects > Firewall Policy, edit the policy: Source, Destination and Service. Look at the policy's logs first, so that you know what really uses it.
- Fine to leave: Hardly ever. While two networks are being joined it can be right for some time. Then write into the comment why, and until when.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-002: An outbound policy allows every service to the internet

- Severity: medium
- Example: A policy from `lan` to `wan1` with source `all`, destination `all` and service `ALL`. The interface `wan1` has the role WAN. Policies for certain sources, such as `Office-LAN`, count too. They come as one finding for each way out, because there is often one for each network. It has the numbers of all of them.
- Why it matters: Malware can send data out and get orders over any port. This is common in small offices, and still worth tightening.
- What to do: Allow only the services people need (web, DNS, mail, VPN clients) and keep security profiles on.
- Where: Policy & Objects > Firewall Policy, edit the policy: Service. The policy's logs show which services people use.
- Fine to leave: In a small office whose programs need many different ports, when security profiles are on and all sessions are logged. Then it is a decision and not an accident.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-003: A policy opens a risky service to the whole internet

- Severity: high
- Example: A policy from `wan1` to `servers` with source `all` and service `RDP`. The port counts, whatever the service is called: FTP, SSH, Telnet, TFTP, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MySQL, RDP and VNC on their usual ports.
- Why it matters: RDP, SMB, SSH and Telnet are searched for and attacked all the time, and ALL includes them. One weak password or missing update lets somebody in.
- What to do: Put these services behind the VPN, or restrict the source to known addresses.
- Where: Policy & Objects > Firewall Policy, edit the policy: put the address objects of those who need it into Source in place of `all`. Or switch the policy off once they come in over the VPN.
- Fine to leave: For a service that is meant for everybody and takes no passwords, such as a file server for customers over SSH that accepts only keys. Never for RDP, SMB or Telnet.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-004: A policy does not log allowed traffic

- Severity: medium
- Example: A policy with Log Allowed Traffic switched off. Or one that logs security events only, and has no security profile: then there is nothing to log.
- Why it matters: After an incident nobody can see who reached what.
- What to do: Set Log allowed traffic to All sessions. Security events is enough only when the policy has security profiles, and then logs only what they find.
- Where: Policy & Objects > Firewall Policy, edit the policy: Log Allowed Traffic, All Sessions.
- Fine to leave: For much traffic that nobody will ever look up, such as the nightly backup between two servers of your own, when the logs would get too large.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-005: Internet traffic is not inspected

- Severity: low
- Example: A policy from `lan` to `wan1` without antivirus, web filter, IPS or another security profile. Or one with profiles and with SSL inspection set to `no-inspection`. With `certificate-inspection` there is a note and no finding.
- Why it matters: Without a security profile the firewall looks at addresses and ports only, so it lets known malware and attacks through. And with a profile it sees what is inside encrypted traffic, such as HTTPS, only when the policy also has an SSL inspection profile that decrypts it, such as deep-inspection.
- What to do: Apply at least IPS and web filtering if the license includes them, together with an SSL inspection profile.
- Where: Policy & Objects > Firewall Policy, edit the policy: Security Profiles, and SSL Inspection below them. Try `deep-inspection` with a few computers first: each needs the FortiGate's certificate, and some programs refuse it.
- Fine to leave: For devices that take no foreign certificate, such as payment terminals, when their policy allows only the addresses they need. Or when something else inspects the same traffic, such as a web proxy.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/889496/security-profiles)

### FGT-006: A policy is hidden by an earlier one

- Severity: medium, high when the earlier policy has the opposite action
- Example: Policy 5 lets `Office-LAN` reach `all` with service `ALL`. Policy 8 stands below it, between the same interfaces, and lets `Office-LAN` reach `File-Server` with `SMB`.
- Why it matters: The policy never applies. Whoever reads or changes it thinks it does something, and it does nothing.
- What to do: Move it above the earlier policy, narrow the earlier one, or delete it.
- Where: Policy & Objects > Firewall Policy: drag the policy above the earlier one. The view By Sequence shows the real order; not every version of 7.4 has it. Before you move a policy, look at what it will allow or block from then on.
- Fine to leave: It does no harm as long as both have the same action, the same security profiles, the same logging and the same NAT. But whoever deletes the earlier policy later switches this one on without knowing.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.8/administration-guide/656084/firewall-policy)

### FGT-007: A policy has no hits

- Severity: low
- Example: A policy that is switched on, its hit counter is 0, no traffic was counted, and no session is open.
- Why it matters: If it allows something, it is an opening that may not be needed. And every extra policy makes the list harder to check.
- What to do: Check whether it is still needed; disable it for a while before deleting.
- Where: Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.
- Fine to leave: When the policy is new, when the counters started again not long ago, for example after a reboot, or when it is for something rare, such as a second internet line.

### FGT-008: A policy had no new connection for 90 days

- Severity: low
- Example: A policy that is switched on, its last new connection was 120 days ago, and no session is open.
- Why it matters: What it was made for may be gone. If it allows something, the opening is still there.
- What to do: Check whether it is still needed.
- Where: Policy & Objects > Firewall Policy, switch the policy off. When nobody has missed it for a while, delete it.
- Fine to leave: When it is for something that happens once or twice a year.

### FGT-009: A policy is disabled or has run out

- Severity: info
- Example: A policy that is switched off. Or one whose own end date, or whose one-time schedule, is over.
- Why it matters: It has no effect now, but it makes the list longer, and somebody can switch it on or change its dates by mistake.
- What to do: Delete it if nobody needs it, or note in its comment why it is kept.
- Where: Policy & Objects > Firewall Policy: select the policy, then Delete. To keep it, edit it and write the reason into Comments.
- Fine to leave: When you switch it on now and then, such as for a supplier who looks after a machine from outside.

### FGT-010: Admin access on an internet interface

- Severity: medium, high for HTTP and Telnet, because they send passwords unencrypted; HTTPS, SSH and SNMP stay medium
- Example: The interface `wan1` has the role WAN, and HTTPS is ticked under Administrative Access: for IPv4, for IPv6 or for a second address.
- Why it matters: Unless trusted hosts limit it, anybody on the internet can try passwords and known bugs on the firewall's own management.
- What to do: Remove these from Administrative access on the WAN interface; manage it from the LAN or over VPN, and set trusted hosts for every admin.
- Where: Network > Interfaces, edit the interface: Administrative Access, IPv4 and IPv6, and each address under Secondary IP Address. First make sure that you reach the FortiGate from the LAN or over VPN, so that you don't lock yourself out. Trusted hosts: System > Administrators, edit each one, Restrict login to trusted hosts. They count from everywhere, so before you save, put in the addresses you work from yourself, also in the LAN, and those of your monitoring.
- Fine to leave: For HTTPS, SSH and SNMP, when every admin has trusted hosts, for IPv6 too if the interface has it. The review can't see them, so the finding stays. Never for HTTP and Telnet: trusted hosts don't keep anybody from reading the password on its way.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.0/best-practices/555436/hardening)

### FGT-011: A server open to the internet has no protection against attacks

- Severity: low
- Example: A policy from `wan1` to `Web-Server` with source `all` and service `HTTPS`, without IPS and without a web application firewall. Antivirus or a web filter alone doesn't count.
- Why it matters: Everybody on the internet can reach this server, and the firewall looks only at addresses and ports. IPS looks inside the traffic for known attacks and can stop them. In encrypted traffic it sees little, as long as the FortiGate doesn't look into it.
- What to do: Choose an IPS profile in the policy, if the license includes it. Keep the server up to date in any case.
- Where: Policy & Objects > Firewall Policy, edit the policy: Security Profiles, IPS. For HTTPS also SSL Inspection: a profile that is set to `Protecting SSL Server` and has the certificate of your server. Do it at a quiet hour, and then try whether the server still answers.
- Fine to leave: When the policy leads to something that protects the server itself, such as a web proxy of your own. A protection service on the internet is no reason: whoever knows the address of your server goes past it. Allow only the addresses of that service as the source, then this finding goes away too.
- [Documentation of the maker](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/55107/protecting-an-ssl-server)

### What the FortiGate review does not look at

No finding about these does not mean that they are fine.

- Policies that allow every service to certain destinations only, and those between your own networks that are for certain sources only. FGT-001 needs `all` as the source and as the destination, and FGT-002 as the destination.
- Services that open every port of TCP or of UDP, but not of both. FGT-001 and FGT-002 also pass over a service of your own that the relay can't read completely, or that is limited to certain destinations, applications or source ports. They don't say when somebody limited the service `ALL` itself.
- Whether an SSL inspection profile has the certificate of your server. Without it, IPS sees little of encrypted traffic to the server.
- Interfaces to the internet without the role WAN, when nothing shows it, such as a line that gets its address by DHCP. For FGT-002, FGT-003, FGT-005, FGT-010 and FGT-011 only the role counts, and the SD-WAN zone `virtual-wan-link`. The report asks about an interface with a public IPv4 address or with PPPoE that has another role.
- Services other than those of FGT-003 that are open to the whole internet, such as a website over HTTPS. FGT-011 names them only when nothing protects them against attacks.
- Whether a service that is only for certain destinations leads anywhere, unless the policy is for all destinations, and which ports a service for certain applications opens. The report names such a policy under "not checked" when a port of FGT-003 can be open.
- Services that are open to some addresses of the internet only. That is often right, and only you know whose addresses they are.
- To which computer and port a virtual IP leads.
- IPS for ping and for the parts of an IPsec VPN that are open to the internet, and in a policy that FGT-001 or FGT-003 names already. FGT-011 passes over these.
- The local-in policies, which can limit or open the access to the FortiGate itself.
- The admins: who they are, their trusted hosts, their passwords, and whether they need a second factor.
- What is set in a security profile, in a profile group, and in an SSL inspection profile of your own.
- Address objects that overlap or lie inside each other. For hidden policies the review compares the names, and sees only whether objects hold every address.
- Policies of other kinds, such as those for the web proxy, for multicast and against floods of traffic (DoS).
- Other virtual domains (VDOMs) than the one that the review reads.
- The hit counters of policies that are hidden by an earlier one. FGT-006 names them already, so FGT-007 and FGT-008 don't.
- The VPN: who can connect, and how strong its encryption is.
- Whether the firmware has known bugs, and whether licenses and signatures are up to date. The report names the version, and says when the relay was not tested with it.
- Logs, attacks that are going on, and how busy the FortiGate is.
- Everything that doesn't pass the FortiGate, such as a second router, or two computers in the same network.
