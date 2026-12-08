const fs = require("fs");
const M = require("./build.js");
const { Document, Packer, Paragraph, TextRun, PageOrientation, LevelFormat, AlignmentType, HeadingLevel } = require("docx");
const { h1, h2, h3, p, bullets, numbered, table, tcap, code, fig, gap, headings } = M;

const out = [];
const B = (...x) => x.flat().forEach((e) => out.push(e));
const OK = { col: 4, map: { Allow: "E2F0D9", Deny: "F8D7DA", Redirect: "FFF2CC" } };
const RW = [640, 1600, 1850, 2150, 880, 2518]; // rule table widths (sum 9638)
const rhead = ["ID", "Source", "Destination", "Service / application", "Action", "Inspection and notes"];
const rules = (rows) => table(rhead, rows, RW, { size: 16, colorCol: OK });

// ------------------------------------------------------------ 3 (cont.)
B(h2("3.1 Topology Overview"));
B(p("The architecture is organised into **zones of decreasing exposure**. Traffic from the Internet can only reach the DMZ or the cloud edge; the DMZ cannot initiate connections to the inside; the user LAN cannot reach servers except on named ports; and the management subnet is the only place from which administration is possible. The AWS VPC mirrors the same idea with public, inspection, application, data and security subnets. Every zone-to-zone path crosses a numbered **trust boundary (B1-B6)** where a specific rule set in Section 4 is enforced."));
B(p("Two firewalls protect the on-premises site. **FW-EDGE** is a high-availability next-generation firewall (NGFW) that terminates the Internet link, the remote-access VPN and the site-to-site IPsec tunnel, and hosts the DMZ interface. **FW-INT** is a second, internal firewall that segments the user, server and management networks. Using two firewalls (ideally from different vendors) means a single configuration flaw or vulnerability does not expose the inside network."));
B(h2("3.2 Zones and Address Plan"));
B(tcap("Zones, address ranges and enforcement points"));
B(table(["Zone", "CIDR", "Trust", "Main contents", "Enforced by"], [
  ["Internet", "Any", "None", "Customers, remote staff, attackers", "FW-EDGE, AWS WAF / IGW"],
  ["DMZ", "10.10.10.0/24", "Low", "Reverse proxy + WAF (.10), mail gateway (.20), external DNS (.30), secure web proxy (.40)", "FW-EDGE (B1, B2)"],
  ["User LAN", "10.10.20.0/24", "Medium", "Employee endpoints with EDR; 802.1X, client isolation", "FW-INT (B3)"],
  ["Server VLAN", "10.10.30.0/24", "High", "AD/DNS (.10), app server (.20), file (.30), ERP API/DB (.40), backup (.50), internal mail (.25)", "FW-INT (B3)"],
  ["Management / SOC", "10.10.99.0/24", "Highest", "SIEM (.10), jump host (.20), EDR/patch console (.30), sandbox (.40)", "FW-INT (B3)"],
  ["AWS public subnet", "10.20.1.0/24", "Low", "ALB, AWS WAF, NAT gateway", "IGW, WAF, SG (B5)"],
  ["AWS inspection subnet", "10.20.0.0/24", "Control", "AWS Network Firewall endpoints", "Route tables force traffic through it"],
  ["AWS app subnet", "10.20.2.0/24", "Medium", "Application tier (EC2/ECS) with host agent", "Security groups, NACL (B6)"],
  ["AWS data subnet", "10.20.3.0/24", "High", "RDS, VPC endpoints for S3 and KMS", "Security groups, NACL (B6)"],
  ["AWS security subnet", "10.20.99.0/24", "Highest", "Suricata sensors (Traffic Mirroring target), log forwarder", "Security groups (B6)"],
], [1500, 1350, 800, 3700, 2288], { size: 16 }));
B(h2("3.3 Trust Boundaries"));
B(tcap("Trust boundaries and why each one matters"));
B(table(["ID", "Boundary", "Enforcement point", "Risk it controls"], [
  ["B1", "Internet <-> DMZ / edge", "FW-EDGE outside interface, inline IPS (N1)", "Direct attack on exposed services; outbound command-and-control"],
  ["B2", "DMZ <-> Internal", "FW-EDGE DMZ interface and FW-INT uplink", "Pivot from a compromised DMZ host to the inside"],
  ["B3", "User LAN <-> Server <-> Management", "FW-INT zone policy", "Lateral movement, ransomware spread, admin abuse"],
  ["B4", "On-premises <-> AWS VPC", "FW-EDGE VPN zone, VGW/TGW, AWS Network Firewall", "Compromise crossing the hybrid boundary in either direction"],
  ["B5", "Internet <-> AWS VPC", "AWS WAF, ALB, security groups, Network Firewall", "Attacks on cloud-hosted application; data exfiltration"],
  ["B6", "Between VPC subnets", "Security-group chaining, stateless NACLs", "Lateral movement inside the cloud; misconfiguration blast radius"],
], [550, 2400, 3200, 3488]));
B(h2("3.4 Hybrid Connectivity Design"));
B(...bullets([
  "**Encrypted transport:** two IPsec tunnels (IKEv2, AES-256-GCM, SHA-384, DH group 20) between FW-EDGE and the AWS virtual private gateway, over separate ISP paths for resilience. Peer addresses are pinned in the firewall policy.",
  "**Least routing:** only 10.10.30.0/24 (application and ERP API hosts) and 10.10.99.0/24 (management) are advertised to AWS; the user LAN is never routed to the VPC. AWS route tables propagate only these prefixes, and transitive routing between VPCs is disabled.",
  "**Inspection on both ends:** decrypted tunnel traffic is inspected by FW-EDGE (IPS profile) and, inside AWS, by AWS Network Firewall, so a threat is stopped whichever side originates it.",
  "**Name resolution:** split-horizon DNS with Route 53 Resolver endpoints; internal names are never published externally.",
  "**Time and logging:** NTP is synchronised on all devices; logs from both sides land in one SIEM so events can be correlated.",
]));
B(h2("3.5 Key Design Decisions"));
B(tcap("Design decisions and justification"));
B(table(["Decision", "Justification"], [
  ["Two firewall tiers (edge + internal)", "Separates perimeter policy from segmentation policy; limits blast radius of a single misconfiguration"],
  ["Reverse proxy and mail/web proxies in the DMZ", "Internet-facing protocols terminate in the DMZ; internal hosts never talk to the Internet directly"],
  ["DMZ cannot initiate to inside (only named pairs)", "A compromised DMZ server cannot scan or attack the LAN"],
  ["Separate management subnet and jump host", "All admin access is funnelled, MFA-protected and recorded"],
  ["Security groups for tier chaining plus NACLs as a coarse backstop", "Stateful SGs give precise control; stateless NACLs add subnet-level deny for known-bad ranges"],
  ["Dedicated security subnet in the VPC", "Keeps sensors and log forwarders away from workloads and out of the attack path"],
], [3600, 6038]));

// ------------------------------------------------------------ 4 Firewall
B(h1("4. Firewall Strategy"));
B(h2("4.1 Firewall Technologies by Layer"));
B(p("Firewalls differ in what they can see. A **stateful packet filter** tracks the state of each connection (new, established, related) so that return traffic is allowed automatically and unsolicited packets are dropped. An **application-layer (next-generation) firewall** goes further: it identifies the application regardless of port, decodes protocols such as HTTP, TLS, DNS and SMTP, and applies URL, file-type and threat policies. A **web application firewall (WAF)** specialises in HTTP attacks such as SQL injection and cross-site scripting. The blueprint uses all three, each where it is strongest."));
B(tcap("Firewall layers used in the hybrid design"));
B(table(["Layer", "Technology", "Stateful inspection", "Application-layer filtering"], [
  ["On-prem perimeter", "FW-EDGE NGFW (HA)", "Connection tracking, SYN-flood protection, rate limiting", "App-ID, URL categories, TLS decryption (selective), IPS and anti-malware profiles"],
  ["On-prem internal", "FW-INT zone firewall", "Zone-based stateful policy", "App-ID for SMB, RDP, SSH, LDAP; block unknown applications"],
  ["Web edge (both sides)", "Reverse proxy + ModSecurity WAF (DMZ); AWS WAF (ALB)", "Full HTTP session tracking", "OWASP Core Rule Set, bot control, rate-based rules, virtual patching"],
  ["Cloud boundary", "AWS Network Firewall", "Stateful rule groups (5-tuple + flow)", "Domain-list and SNI filtering, Suricata-compatible rules"],
  ["Cloud workload", "Security groups", "Stateful (return traffic automatic)", "Not applicable (L3/L4 only); layered under WAF and Network Firewall"],
  ["Cloud subnet", "Network ACLs", "Stateless (explicit return rules)", "Not applicable; used as coarse deny backstop"],
  ["Host", "Windows Defender Firewall / nftables host rules", "Stateful per-host", "Process-aware outbound rules on servers"],
], [1700, 2400, 2500, 3038], { size: 16 }));
B(h2("4.2 Policy Principles"));
B(...bullets([
  "**Default deny with explicit cleanup rule:** the last rule in every rule set drops and logs; logging is sampled to protect the SIEM.",
  "**Allow by named object, not by subnet:** rules reference host and service objects (for example `WEB_RP`, `APP_SRV`) so intent is readable and reviewable.",
  "**Direction matters:** servers do not initiate connections to workstations; DMZ hosts do not initiate to the inside; the cloud initiates only to specific on-premises APIs.",
  "**Inspect what is allowed:** every Allow rule carries a security profile (IPS, anti-malware, URL, file blocking) rather than a bare accept.",
  "**Change control and hygiene:** each rule has an owner, ticket reference and review date; unused rules are removed after 90 days; rule sets are stored in version control and reviewed quarterly.",
  "**Same intent, both sides:** on-premises and AWS policies are written from one requirement list, so a flow permitted on one side is justified on the other.",
]));
B(h2("4.3 Rule Sets by Boundary"));
B(p("The following tables define the rule sets in evaluation order (top to bottom, first match wins). All Allow rules are stateful, so return traffic is implicit. Addresses refer to the plan in Table 4."));

B(h3("B1: Internet <-> DMZ (FW-EDGE outside interface)"));
B(tcap("B1 rule set"));
B(rules([
  ["B1-1", "Any", "Reverse proxy 10.10.10.10", "TCP 443 (HTTPS)", "Allow", "Stateful; TLS 1.2+; IPS + URL profile; new-connection rate limit; SYN cookies"],
  ["B1-2", "Any", "Reverse proxy 10.10.10.10", "TCP 80", "Redirect", "Only a 301 redirect to HTTPS is served"],
  ["B1-3", "Any", "Mail gateway 10.10.10.20", "TCP 25 (SMTP)", "Allow", "SMTP App-ID; STARTTLS; reputation filtering; no open relay"],
  ["B1-4", "Any", "External DNS 10.10.10.30", "UDP/TCP 53", "Allow", "DNS App-ID; response-rate limiting; zone transfers (AXFR) denied"],
  ["B1-5", "Authorised remote users", "FW-EDGE VPN gateway", "UDP 500/4500, TCP 443", "Allow", "IPsec/SSL VPN; MFA; device posture check before access to internal zones"],
  ["B1-6", "Mail gateway", "Internet", "TCP 25", "Allow", "Outbound mail only from the gateway"],
  ["B1-7", "Secure web proxy 10.10.10.40", "Internet", "TCP 80/443", "Allow", "URL categories, malware scan, selective TLS inspection; user traffic only via proxy"],
  ["B1-8", "DMZ hosts", "Approved update / threat-intel FQDNs", "TCP 443", "Allow", "FQDN allow-list only"],
  ["B1-9", "Any", "Any inside zone (10.10.20/30/99.0)", "Any", "Deny", "Log; blocks direct Internet-to-inside access"],
  ["B1-10", "DMZ", "Internet (other)", "Any", "Deny", "Log; DMZ servers cannot reach arbitrary Internet hosts (limits C2)"],
]));
B(gap());
B(h3("B2: DMZ <-> Internal (FW-EDGE inside leg and FW-INT)"));
B(tcap("B2 rule set"));
B(rules([
  ["B2-1", "Reverse proxy 10.10.10.10", "App server 10.10.30.20", "TCP 8443", "Allow", "TLS re-encryption; HTTP App-ID; only this host pair"],
  ["B2-2", "Mail gateway 10.10.10.20", "Internal mail server 10.10.30.25", "TCP 25", "Allow", "SMTP inspection; attachment scanning already done at gateway"],
  ["B2-3", "Internal mail server", "Mail gateway", "TCP 25", "Allow", "Outbound relay through gateway only"],
  ["B2-4", "Internal DNS 10.10.30.10", "External DNS 10.10.10.30", "UDP/TCP 53", "Allow", "Forwarder only; no direct client DNS to Internet"],
  ["B2-5", "User LAN 10.10.20.0/24", "Secure web proxy 10.10.10.40", "TCP 8080", "Allow", "Authenticated proxy (Kerberos/NTLM)"],
  ["B2-6", "Jump host 10.10.99.20", "DMZ hosts", "TCP 22, 443", "Allow", "Admin from jump host only; MFA; session recorded"],
  ["B2-7", "DMZ hosts", "SIEM 10.10.99.10", "TCP 6514, 1514", "Allow", "One-way log and agent traffic (TLS)"],
  ["B2-8", "DMZ", "Any inside zone", "Any", "Deny", "Log and alert: a DMZ host initiating inward is treated as suspicious"],
]));
B(gap());
B(h3("B3: User LAN, Server VLAN and Management (FW-INT)"));
B(tcap("B3 rule set"));
B(rules([
  ["B3-1", "User LAN", "App server 10.10.30.20", "TCP 443", "Allow", "HTTP App-ID; IPS profile"],
  ["B3-2", "User LAN", "AD/DNS 10.10.30.10", "UDP/TCP 53, 88, 389; TCP 636", "Allow", "Domain services only to domain controllers"],
  ["B3-3", "User LAN", "File server 10.10.30.30", "TCP 445 (SMB3, signed)", "Allow", "File-type and anti-malware profile; SMB to other servers denied"],
  ["B3-4", "User LAN", "User LAN (peer to peer)", "SMB, RDP, WinRM", "Deny", "Client isolation stops worm and ransomware spread"],
  ["B3-5", "User LAN", "Management 10.10.99.0/24", "Any", "Deny", "Except B3-9 agent traffic"],
  ["B3-6", "Server VLAN", "User LAN", "Any (new connections)", "Deny", "Servers never initiate to workstations"],
  ["B3-7", "Jump host 10.10.99.20", "Server VLAN", "TCP 22, 3389 (NLA), 5986", "Allow", "MFA; privileged session recording"],
  ["B3-8", "Server VLAN, User LAN", "SIEM 10.10.99.10", "TCP 1514/1515, 6514", "Allow", "Wazuh agent and syslog-TLS"],
  ["B3-9", "Endpoints and servers", "EDR/patch console 10.10.99.30", "TCP 443", "Allow", "Agent check-in, patch and signature delivery"],
  ["B3-10", "Any", "Any", "Any", "Deny", "Cleanup rule; log (sampled)"],
]));
B(gap());
B(h3("B4: On-premises <-> AWS over IPsec"));
B(tcap("B4 rule set (FW-EDGE VPN zone, mirrored by AWS Network Firewall and security groups)"));
B(rules([
  ["B4-1", "AWS tunnel endpoints (pinned)", "FW-EDGE public IP", "UDP 500, 4500", "Allow", "IKEv2 and NAT-T only from the two AWS peer addresses"],
  ["B4-2", "App server 10.10.30.20", "AWS app tier 10.20.2.0/24", "TCP 8443", "Allow", "IPS on decrypted traffic; initiated from on-prem"],
  ["B4-3", "AWS app tier 10.20.2.0/24", "ERP API 10.10.30.40", "TCP 443", "Allow", "Initiated from cloud for one API only; app-layer inspection; rate limit"],
  ["B4-4", "Management 10.10.99.0/24", "VPC 10.20.0.0/16", "TCP 22, 443", "Allow", "Jump host and MFA; AWS Systems Manager preferred over SSH"],
  ["B4-5", "AWS security subnet 10.20.99.0/24", "SIEM 10.10.99.10", "TCP 6514, 1514", "Allow", "Log and alert shipping"],
  ["B4-6", "Backup server 10.10.30.50", "S3 gateway endpoint", "TCP 443", "Allow", "Writes to Object Lock bucket; KMS-encrypted"],
  ["B4-7", "Internal DNS", "Route 53 Resolver endpoint", "UDP/TCP 53", "Allow", "Split-horizon name resolution"],
  ["B4-8", "Any", "Any (through tunnel)", "Any", "Deny", "No user-LAN access to VPC; no transitive routing; log"],
]));
B(gap());
B(h3("B5: Internet <-> AWS VPC (WAF, ALB, Network Firewall, NAT)"));
B(tcap("B5 rule set"));
B(rules([
  ["B5-1", "Internet", "ALB (public subnet)", "TCP 443", "Allow", "AWS WAF: managed OWASP and bot rules, rate-based rule; ACM certificate; TLS 1.2+"],
  ["B5-2", "Internet", "ALB", "TCP 80", "Redirect", "301 redirect to HTTPS"],
  ["B5-3", "ALB", "App tier 10.20.2.0/24", "TCP 8443", "Allow", "Security group references the ALB group (not a CIDR)"],
  ["B5-4", "Internet", "Any instance or database", "Any other port", "Deny", "No public IPs on app or data tiers"],
  ["B5-5", "Internet", "Instances", "TCP 22, 3389", "Deny", "No inbound administration from the Internet; use Systems Manager Session Manager"],
  ["B5-6", "App tier", "Internet via NAT", "TCP 443 to allow-listed domains", "Allow", "Network Firewall domain list; Suricata-compatible rules; block unknown SNI"],
  ["B5-7", "App tier", "External DNS resolvers", "UDP/TCP 53", "Deny", "Route 53 Resolver DNS Firewall instead; blocks tunnelling and known-bad domains"],
]));
B(gap());
B(h3("B6: Inside the VPC (security groups and NACLs)"));
B(tcap("B6 rule set"));
B(rules([
  ["B6-1", "ALB security group", "App security group", "TCP 8443", "Allow", "Stateful; source is a security group"],
  ["B6-2", "App security group", "DB security group", "TCP 5432 (TLS)", "Allow", "Database accepts only the app group"],
  ["B6-3", "App security group", "VPC endpoints (S3, KMS, SSM)", "TCP 443", "Allow", "Private access; endpoint policies restrict buckets and keys"],
  ["B6-4", "On-prem jump host", "App security group", "TCP 22", "Allow", "Only via VPN; break-glass; Session Manager preferred"],
  ["B6-5", "App and DB ENIs", "Suricata mirror target", "UDP 4789 (VXLAN)", "Allow", "Traffic Mirroring to the security subnet"],
  ["B6-6", "DB security group", "Any (outbound)", "Any", "Deny", "Databases cannot initiate outbound connections"],
  ["B6-7", "NACL (stateless)", "Subnet boundaries", "Ephemeral 1024-65535; known-bad CIDRs", "Deny", "Return traffic explicitly allowed; blocklist maintained by SOAR"],
]));
B(gap());

B(h2("4.4 Reference Implementation: Edge Firewall (nftables)"));
B(p("The listing below implements the stateful core of B1, B2 and B4 on a Linux-based edge firewall. On a commercial NGFW the same policy is entered as security rules with profiles. In the Linux version, application-layer inspection is added by sending allowed flows to Suricata through the NFQUEUE target (the `queue` statement with the bypass flag), so the IPS issues the final verdict."));
B(...code([
  "#!/usr/sbin/nft -f",
  "# FW-EDGE: stateful perimeter policy, default deny",
  "flush ruleset",
  "",
  "define WAN      = \"eth0\"",
  "define DMZ      = \"eth1\"",
  "define INSIDE   = \"eth2\"",
  "define IPSEC    = \"vti0\"",
  "define WEB_RP   = 10.10.10.10",
  "define MAIL_GW  = 10.10.10.20",
  "define DNS_EXT  = 10.10.10.30",
  "define APP_SRV  = 10.10.30.20",
  "define ERP_API  = 10.10.30.40",
  "define AWS_APP  = 10.20.2.0/24",
  "",
  "table inet edge {",
  "  set blocked_v4 {              # filled by SOAR / threat-intel feed",
  "    type ipv4_addr; flags interval;",
  "  }",
  "",
  "  chain input {",
  "    type filter hook input priority 0; policy drop;",
  "    ct state established,related accept",
  "    ct state invalid drop",
  "    iif \"lo\" accept",
  "    ip saddr @blocked_v4 drop",
  "    iifname $INSIDE ip saddr 10.10.99.0/24 tcp dport 22 accept   # mgmt only",
  "    iifname $WAN udp dport { 500, 4500 } accept                  # IKEv2 / NAT-T",
  "    icmp type echo-request limit rate 5/second accept",
  "  }",
  "",
  "  chain forward {",
  "    type filter hook forward priority 0; policy drop;",
  "    ct state established,related accept",
  "    ct state invalid drop",
  "    ip saddr @blocked_v4 drop",
  "",
  "    # B1: Internet -> DMZ (named hosts and ports only)",
  "    iifname $WAN oifname $DMZ ip daddr $WEB_RP tcp dport { 80, 443 } \\",
  "        ct state new limit rate 500/second accept",
  "    iifname $WAN oifname $DMZ ip daddr $MAIL_GW tcp dport 25 ct state new accept",
  "    iifname $WAN oifname $DMZ ip daddr $DNS_EXT meta l4proto { tcp, udp } \\",
  "        th dport 53 ct state new accept",
  "",
  "    # B2: DMZ -> inside, one host pair only",
  "    iifname $DMZ oifname $INSIDE ip saddr $WEB_RP ip daddr $APP_SRV \\",
  "        tcp dport 8443 ct state new accept",
  "",
  "    # B4: AWS app tier -> ERP API only (initiated from cloud)",
  "    iifname $IPSEC oifname $INSIDE ip saddr $AWS_APP ip daddr $ERP_API \\",
  "        tcp dport 443 ct state new accept",
  "",
  "    # Everything else is logged (rate limited) and dropped",
  "    limit rate 10/second log prefix \"FW-EDGE DROP: \"",
  "    counter drop",
  "  }",
  "}",
], "Listing 1: nftables policy for FW-EDGE"));
B(h2("4.5 Reference Implementation: AWS Security Groups (CloudFormation)"));
B(p("Security groups chain the tiers together by referencing each other, not by IP address, so the policy continues to hold when instances scale or change addresses. The database group has no outbound access."));
B(...code([
  "AWSTemplateFormatVersion: \"2010-09-09\"",
  "Description: Tiered security groups for the hybrid blueprint (B5 / B6)",
  "Parameters:",
  "  VpcId:",
  "    Type: AWS::EC2::VPC::Id",
  "  OnPremMgmtCidr:",
  "    Type: String",
  "    Default: 10.10.99.0/24",
  "Resources:",
  "  AlbSG:",
  "    Type: AWS::EC2::SecurityGroup",
  "    Properties:",
  "      GroupDescription: Internet-facing ALB, HTTPS only",
  "      VpcId: !Ref VpcId",
  "      SecurityGroupIngress:",
  "        - IpProtocol: tcp",
  "          FromPort: 443",
  "          ToPort: 443",
  "          CidrIp: 0.0.0.0/0",
  "  AppSG:",
  "    Type: AWS::EC2::SecurityGroup",
  "    Properties:",
  "      GroupDescription: App tier, reachable only from ALB and on-prem jump host",
  "      VpcId: !Ref VpcId",
  "      SecurityGroupIngress:",
  "        - IpProtocol: tcp",
  "          FromPort: 8443",
  "          ToPort: 8443",
  "          SourceSecurityGroupId: !Ref AlbSG",
  "        - IpProtocol: tcp",
  "          FromPort: 22",
  "          ToPort: 22",
  "          CidrIp: !Ref OnPremMgmtCidr",
  "  DbSG:",
  "    Type: AWS::EC2::SecurityGroup",
  "    Properties:",
  "      GroupDescription: Database tier, reachable only from the app tier",
  "      VpcId: !Ref VpcId",
  "      SecurityGroupIngress:",
  "        - IpProtocol: tcp",
  "          FromPort: 5432",
  "          ToPort: 5432",
  "          SourceSecurityGroupId: !Ref AppSG",
  "      SecurityGroupEgress:        # neutralise the default allow-all egress",
  "        - IpProtocol: \"-1\"",
  "          CidrIp: 127.0.0.1/32",
], "Listing 2: CloudFormation security groups (ALB, app, database)"));
B(h2("4.6 How Stateful and Application-Layer Filtering Work Together"));
B(...bullets([
  "**Stateful inspection** removes whole classes of attack at the connection level: unsolicited inbound packets, invalid TCP flag combinations, out-of-state packets and simple flood patterns never reach the application layer.",
  "**Application-layer filtering** handles what a port number cannot describe. Port 443 may carry a normal customer session or a tunnelled command-and-control channel; App-ID, TLS fingerprinting and SNI/domain lists separate them.",
  "**Selective TLS inspection** is applied to outbound user web traffic (with legal and privacy exemptions for banking and health categories) and to the DMZ reverse proxy, which terminates TLS by design. Inspection cost is concentrated where the risk is highest.",
  "**Layer compensation:** if an attacker bypasses the WAF with an unknown payload, the app-layer IPS and host agent still have a chance to detect it; if a security group is misconfigured, the Network Firewall domain list and DNS Firewall limit the damage.",
]));

// ------------------------------------------------------------ 5 IDS/IPS
B(h1("5. Intrusion Detection and Prevention Deployment"));
B(h2("5.1 Network-Based versus Host-Based Sensors"));
B(p("An **IDS** detects and alerts; an **IPS** sits in the traffic path and can also block. Sensors are either network-based (NIDS/NIPS), analysing packets on a link, or host-based (HIDS), analysing activity on an individual machine such as processes, files, registry changes and logs. They see different things, so the blueprint deploys both."));
B(tcap("Comparison of NIDS/NIPS and HIDS"));
B(table(["Criterion", "Network-based (NIDS/NIPS)", "Host-based (HIDS / EDR)"], [
  ["Visibility", "All traffic crossing the monitored link, including devices that cannot run agents", "Process, file, registry, memory, local logins and commands on that host"],
  ["Encrypted traffic", "Limited unless TLS is decrypted; relies on metadata, JA3/SNI, flow patterns", "Sees activity after decryption, on the endpoint itself"],
  ["Deployment effort", "A few strategic points (TAP, SPAN, mirroring)", "One agent per host; needs lifecycle management"],
  ["Prevention", "Inline IPS can drop packets before they reach targets", "Can kill processes, quarantine files, isolate the host"],
  ["Blind spots", "Encrypted payloads, traffic that bypasses the sensor, host-local activity", "Hosts without agents, kernel-level evasion, agent tampering"],
  ["Best for", "Scans, exploit attempts, C2 beaconing, lateral movement across segments", "Malware execution, persistence, privilege escalation, file integrity"],
  ["Cloud fit", "Traffic Mirroring, GWLB-based inspection, Network Firewall", "Agents on EC2, containers and managed-instance fleets"],
], [1600, 4000, 4038], { size: 16 }));
B(h2("5.2 Selection and Justification"));
B(p("The blueprint uses a **hybrid sensor model**. Network sensors give broad, agentless coverage of every boundary, which is essential at B1, B4 and B5 where the organisation does not control the other end of the connection. Host sensors give depth where encryption hides content from the network and where a compromised machine must be isolated quickly. The rule of thumb used for placement is: *prevent inline only where confidence is high and failure is acceptable; detect passively everywhere else; and put an agent on every asset that can run one.*"));
B(p("**Inline (IPS) mode** is used only at the Internet edge (N1) and the cloud edge (N5), where traffic is mostly untrusted and well-understood signatures (exploit kits, known C2, SQL injection) can be blocked safely. **Passive (IDS) mode** is used on internal segments (N2, N3, N4), because blocking inside the network can interrupt business processes if a signature gives a false positive; alerts feed the SIEM and SOAR, which decide on containment."));
B(h2("5.3 Sensor Placement"));
B(tcap("Sensor placement, mode and justification (see Figure 2 for locations)"));
B(table(["Sensor", "Type", "Location", "Mode", "Detects", "Justification"], [
  ["N1", "NIPS", "FW-EDGE (Internet-facing)", "Inline", "Exploit attempts, scans, known C2, malware downloads", "First line; blocks high-confidence threats before they reach the DMZ; fail-open policy to keep services up"],
  ["N2", "NIDS", "DMZ switch (SPAN)", "Passive", "Web attacks passing the WAF, DMZ-to-inside probing", "Detects a compromised DMZ host trying to move inward; DMZ is the most attacked segment"],
  ["N3", "NIDS", "Server VLAN (TAP) and FW-INT uplink", "Passive", "Lateral movement, SMB/RDP abuse, Kerberos attacks, data staging", "East-west visibility where the crown jewels are; no inline risk to ERP and AD"],
  ["N4", "NIDS", "AWS security subnet (Traffic Mirroring from app and DB ENIs)", "Passive", "Cloud east-west attacks, suspicious DB access, C2 from cloud", "Closes the cloud visibility gap; mirror does not add latency to workloads"],
  ["N5", "NIPS", "AWS Network Firewall (inspection subnet)", "Inline", "Exploits and malicious domains on egress and VPN traffic", "Cloud-edge prevention; Suricata-compatible rules reuse on-prem content"],
  ["H1", "HIDS", "DMZ hosts (proxy, mail, DNS)", "Agent", "File integrity changes, web shells, suspicious processes", "Exposed hosts are the likeliest first compromise"],
  ["H2", "HIDS/EDR", "Employee endpoints", "Agent", "Malware execution, ransomware behaviour, credential theft", "Endpoints are the common entry point via phishing; enables host isolation"],
  ["H3", "HIDS/EDR", "On-prem servers (AD, ERP, file)", "Agent", "Privilege escalation, persistence, tampering, log clearing", "Protects critical assets with high-fidelity local telemetry"],
  ["H4", "HIDS", "AWS EC2/ECS app tier", "Agent", "Container escape, unauthorised changes, vulnerable packages", "Identical visibility on both sides of the hybrid boundary"],
], [550, 750, 1900, 800, 2300, 3338], { size: 15 }));
B(h2("5.4 Detection Content"));
B(p("Detection quality depends on rules as much as on placement. The blueprint starts with the Emerging Threats Open ruleset for Suricata and adds site-specific rules for the threats in the risk register. The listing contains five custom rules; variables such as `$USER_NET` and `$SERVER_NET` are defined in `suricata.yaml` to match the address plan."));
B(...code([
  "# SQL injection attempt against the DMZ web tier (T2)",
  "alert http $EXTERNAL_NET any -> $DMZ_NET any (msg:\"WEB SQLi UNION SELECT in URI\"; \\",
  "    flow:to_server,established; http.uri; content:\"union\"; nocase; \\",
  "    content:\"select\"; nocase; distance:0; classtype:web-application-attack; \\",
  "    sid:1000001; rev:1;)",
  "",
  "# SSRF attempt towards the cloud instance-metadata endpoint (T2, T5)",
  "alert http $EXTERNAL_NET any -> any any (msg:\"WEB SSRF to cloud metadata IP\"; \\",
  "    flow:to_server,established; http.uri; content:\"169.254.169.254\"; \\",
  "    classtype:web-application-attack; sid:1000002; rev:1;)",
  "",
  "# SSH brute force against any exposed host (T8)",
  "alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:\"SSH brute-force attempt\"; \\",
  "    flow:to_server; flags:S; threshold:type both, track by_src, count 5, \\",
  "    seconds 60; classtype:attempted-admin; sid:1000003; rev:1;)",
  "",
  "# Burst of SMB connections from the user LAN to the server VLAN (T3)",
  "alert tcp $USER_NET any -> $SERVER_NET 445 (msg:\"Possible SMB lateral movement\"; \\",
  "    flow:to_server; flags:S; threshold:type both, track by_src, count 10, \\",
  "    seconds 30; classtype:attempted-recon; sid:1000004; rev:1;)",
  "",
  "# Very long DNS label, typical of DNS tunnelling (T6)",
  "alert dns $HOME_NET any -> any any (msg:\"Possible DNS tunnelling, long label\"; \\",
  "    dns.query; pcre:\"/^[a-z0-9]{40,}\\./i\"; classtype:bad-unknown; \\",
  "    sid:1000005; rev:1;)",
], "Listing 3: custom Suricata rules"));
B(h2("5.5 Tuning, Response and Operation"));
B(...bullets([
  "**Baseline first:** sensors run in detect-only mode for two weeks before any rule is switched to drop; noisy rules are suppressed or thresholded.",
  "**Severity-driven action:** high-confidence signatures (known exploit, malware download) drop inline; medium confidence alert and tag; low confidence is logged for hunting.",
  "**Fail-open versus fail-closed:** inline sensors at the edge use bypass (fail-open) so a sensor failure does not stop the business; this risk is covered by the passive sensors and host agents behind it.",
  "**Encrypted traffic:** where decryption is not allowed, the sensors still use TLS metadata (SNI, JA3/JA4, certificate anomalies) and flow behaviour.",
  "**Content lifecycle:** rules updated daily from threat-intelligence feeds; custom rules are version-controlled, peer-reviewed and tested against recorded traffic before release.",
  "**Metrics:** alert volume, true-positive rate, mean time to triage and the share of alerts that map to ATT&CK techniques are reviewed monthly.",
]));
B(h2("5.6 Cloud-Native Detection"));
B(p("Network sensors are complemented by cloud-native services that need no agents: **Amazon GuardDuty** (analyses VPC Flow Logs, DNS logs and CloudTrail for anomalies such as credential misuse or communication with known-bad IPs), **VPC Flow Logs** and **CloudTrail** for forensics, **AWS Config** and **Security Hub** for configuration drift, and **GuardDuty Malware Protection** for EBS and S3 scanning. Findings are forwarded to the same SIEM as the on-premises sensors so that the SOC works from one queue."));

// ------------------------------------------------------------ 6 Malware
B(h1("6. Malware Defense Strategy"));
B(h2("6.1 Layered Overview"));
B(p("Malware reaches an enterprise through email, web downloads, removable media, exposed services and compromised suppliers. Because each channel is different and attackers constantly modify their code, the strategy is built on the principle that **a sample must pass several independent checks that use different detection methods**: reputation and signatures at the gateways, detonation and behaviour analysis in the sandbox, behaviour and exploit protection on the endpoint, and correlation in the SOC. Figure 3 shows the pipeline."));
B(...fig("out/fig3_malware_flow.png", 6.3, "Malware and zero-day defense pipeline with feedback loop"));
B(h2("6.2 Endpoint Protection"));
B(tcap("Endpoint and server controls"));
B(table(["Control", "Implementation", "Threat addressed"], [
  ["EDR / next-gen antivirus", "Agent on every endpoint and server (on-prem and EC2) with behaviour analytics, ransomware rollback and remote host isolation", "Fileless malware, ransomware, credential theft"],
  ["Application allow-listing", "Windows Defender Application Control / AppLocker on servers; script control on endpoints", "Unknown executables, living-off-the-land abuse"],
  ["Attack-surface reduction", "Block Office child processes, block credential dumping from LSASS, block unsigned USB executables", "Macro malware, post-exploitation"],
  ["Hardening and patching", "CIS benchmarks; critical patches within 7 days (exploited vulnerabilities within 48 hours); automatic OS and browser updates", "Exploitation of known vulnerabilities"],
  ["Privilege management", "No local admin rights; LAPS for unique local passwords; tiered admin accounts", "Lateral movement and privilege escalation"],
  ["Device control", "USB mass-storage blocked except approved devices; disk encryption (BitLocker)", "Removable-media malware, data loss"],
  ["Host firewall", "Default deny inbound; process-aware outbound on servers", "Worm propagation, C2"],
], [2300, 4800, 2538], { size: 16 }));
B(h2("6.3 Email Security"));
B(p("Email is the most common initial access vector, so email defense is placed in front of everything else. The mail security gateway in the DMZ performs these steps in order:"));
B(...numbered([
  "**Connection checks:** IP reputation, rate limiting, TLS enforcement and recipient validation (rejects unknown users during the SMTP conversation).",
  "**Authentication checks:** SPF, DKIM and DMARC evaluation. Messages that spoof the company domain and fail DMARC are rejected.",
  "**Content filtering:** multi-engine antivirus, anti-spam, attachment-type policy (executables, scripts and macro-enabled documents blocked or stripped), password-protected archives held for review.",
  "**Link protection:** URLs are rewritten and checked at click time against reputation services and the sandbox.",
  "**Sandbox detonation:** unknown or risky attachments are held, detonated (Section 6.5) and released only on a clean verdict.",
  "**Post-delivery response:** if a message is later found malicious, it is retracted from mailboxes automatically and the sender, hash and URLs are added to blocklists.",
], "num1"));
B(p("The company publishes the following DNS records so that other organisations can verify its mail and so that spoofed mail is rejected. DMARC is introduced gradually (policy `none`, then `quarantine`, then `reject`) while aggregate reports are reviewed. The domain and IP address are placeholders from reserved documentation ranges."));
B(...code([
  "; SPF: only the mail gateway and the authorised bulk sender may send",
  "corp.example.            IN TXT \"v=spf1 ip4:203.0.113.20 include:amazonses.com -all\"",
  "",
  "; DKIM: 2048-bit public key published under selector mg1",
  "mg1._domainkey.corp.example. IN TXT \"v=DKIM1; k=rsa; p=<public-key-base64>\"",
  "",
  "; DMARC: reject spoofed mail, strict alignment, daily aggregate reports",
  "_dmarc.corp.example.     IN TXT ( \"v=DMARC1; p=reject; pct=100; adkim=s; aspf=s; \"",
  "                                  \"rua=mailto:dmarc@corp.example\" )",
], "Listing 4: SPF, DKIM and DMARC records"));
B(h2("6.4 Web and DNS Filtering"));
B(...bullets([
  "All user web access goes through the DMZ secure web proxy (B1-7, B2-5): URL categories, reputation, file-type blocking, anti-malware scanning and selective TLS inspection.",
  "A filtering DNS resolver blocks newly registered domains, known C2 and phishing domains, and sinkholes them so infected hosts are identified by their queries.",
  "Direct outbound DNS, DoH and unmanaged proxies from endpoints are blocked at FW-INT and FW-EDGE, so users and malware cannot bypass the filters.",
]));
B(h2("6.5 Sandboxing for Zero-Day Threats"));
B(p("A zero-day threat has no known signature or reputation, so signature-based tools cannot catch it. A **sandbox** executes the suspicious file or opens the link in an instrumented virtual machine and watches what it does: processes created, registry and file changes, persistence mechanisms, network connections and attempts to detect the analysis environment. Behaviour, not appearance, produces the verdict."));
B(tcap("Sandbox workflow"));
B(table(["Step", "Action", "Outcome"], [
  ["1. Submit", "Mail gateway, web proxy, EDR and manual upload send files with no known-clean reputation", "Sample hashed; known-good and known-bad skipped"],
  ["2. Hold", "The message or download is held for up to 5 minutes (configurable by risk)", "User is protected while analysis runs"],
  ["3. Detonate", "File opened in several OS and application versions in isolated VMs on the management subnet, with no route to production", "Behaviour log, network indicators, screenshots"],
  ["4. Score", "Rules and machine-learning model combine behaviours (for example macro spawns PowerShell that downloads an executable)", "Verdict: clean, suspicious or malicious"],
  ["5. Enforce", "Clean: release. Suspicious: quarantine and analyst review. Malicious: block, retract, alert", "Automatic action at the gateway"],
  ["6. Share", "Hashes, domains, IPs and URLs are pushed to FW-EDGE, FW-INT, proxy, DNS filter, EDR and AWS (Network Firewall lists, WAF IP sets)", "Protection extends to every layer within minutes"],
], [1300, 5400, 2938], { size: 16 }));
B(...bullets([
  "**Evasion handling:** analysis uses long timers, simulated user activity and hardened VMs to resist sandbox-aware malware; samples that refuse to run are scored as suspicious.",
  "**Isolation:** the sandbox network is isolated from production and its Internet access is routed through an anonymising egress that is blocked from the corporate range.",
  "**Privacy:** documents with personal data are analysed on-premises; cloud sandboxing is used only for executables and links.",
  "**Compensating controls for a miss:** if a zero-day passes the sandbox, behaviour-based EDR, exploit mitigation, application allow-listing, inline virtual patching and segmentation still limit the damage.",
]));
B(h2("6.6 Cloud Workload Malware Protection"));
B(p("Cloud workloads use EDR/HIDS agents on instances, **GuardDuty Malware Protection** for EBS volumes and S3 uploads, an image-scanning step in the CI/CD pipeline for container images, and immutable infrastructure: instances are replaced from a known-good image rather than cleaned in place. Public S3 buckets are blocked, and upload buckets are scanned before objects are made available to other services."));
B(h2("6.7 Recovery and Resilience"));
B(p("Prevention cannot be perfect, so recovery is planned. Backups follow the 3-2-1 rule (three copies, two media, one off-site). The off-site copy is stored in an S3 bucket with **Object Lock (compliance mode)** and KMS encryption, written only by the backup server through the B4-6 rule, so ransomware that controls the network or administrator accounts cannot delete it. Restore tests are performed quarterly and recovery time objectives are recorded for each asset class."));

// ------------------------------------------------------------ 7 SOC
B(h1("7. Monitoring, SOC Integration and Automated Response"));
B(p("Controls only deliver value when someone sees their output and acts. The blueprint therefore treats the SIEM as part of the architecture: every layer sends telemetry to it, and its correlation rules turn separate alerts into incidents."));
B(h2("7.1 Telemetry Sources"));
B(tcap("Log sources and what they provide"));
B(table(["Source", "Transport", "Value to the SOC"], [
  ["FW-EDGE, FW-INT firewall logs", "Syslog over TLS (6514)", "Allowed and denied flows, app identification, threat logs"],
  ["Suricata N1-N5 (EVE JSON)", "Filebeat / Wazuh agent", "Alerts, DNS, HTTP, TLS and flow metadata"],
  ["EDR and Wazuh agents (H1-H4)", "Agent to manager (1514/1515)", "Process, file, registry and login events; host isolation actions"],
  ["Mail gateway and web proxy", "Syslog over TLS", "Delivered, blocked and retracted messages; URL verdicts"],
  ["Sandbox", "API / syslog", "Verdicts, behaviour reports, extracted indicators"],
  ["Active Directory", "Windows event forwarding", "Logons, privilege changes, Kerberos anomalies"],
  ["AWS CloudTrail, GuardDuty, Config, Flow Logs", "S3 / EventBridge to SIEM", "API activity, findings, configuration drift, network flows"],
], [3300, 2700, 3638], { size: 16 }));
B(h2("7.2 Cross-Boundary Correlation Use Cases"));
B(tcap("SIEM correlation rules that span layers"));
B(table(["Use case", "Signals combined", "Priority and action"], [
  ["Phishing leading to execution", "Sandbox or gateway flag + EDR process alert on the same user within 30 minutes", "High: isolate host, reset credentials, retract similar emails"],
  ["Lateral movement to servers", "N3 SMB burst + new admin logon on AD + EDR alert on source host", "Critical: isolate source, disable account, block at FW-INT"],
  ["Hybrid pivot", "Unusual traffic from AWS app subnet to ERP API (B4-3) + GuardDuty finding on that instance", "Critical: quarantine instance via security group swap, rotate credentials"],
  ["Data exfiltration", "Large outbound flow to rare destination + DNS tunnelling rule + DLP match", "High: block destination on FW-EDGE and AWS, investigate host"],
  ["Cloud misconfiguration", "AWS Config rule violation (open security group or public bucket)", "Medium to high: auto-remediate and notify owner"],
  ["Credential attack", "Many VPN or SSH failures from one source followed by a success", "High: lock account, block source, force MFA re-enrolment"],
], [2100, 4100, 3438], { size: 16 }));
B(h2("7.3 Incident Response Flow for a Cross-Boundary Compromise"));
B(...numbered([
  "**Detect and triage:** a correlated alert opens a ticket with severity, affected assets and ATT&CK technique.",
  "**Contain automatically:** SOAR isolates the endpoint through the EDR, adds the attacker address to the nftables set and an AWS NACL entry, and swaps the instance security group to a quarantine group.",
  "**Scope:** analysts search the SIEM for the same indicators across email, DNS, firewall and CloudTrail logs on both sides of the boundary.",
  "**Eradicate:** malicious files and persistence are removed; compromised credentials and keys rotated; vulnerable systems patched or rebuilt from a clean image.",
  "**Recover:** restore from immutable backups if needed; monitor closely for re-infection.",
  "**Learn:** a post-incident review updates rules, firewall objects, risk register and playbooks (aligned with NIST SP 800-61).",
], "num2"));
B(h2("7.4 Automated Containment Example"));
B(p("The script below illustrates a SOAR action that blocks a hostile public IP on both sides of the hybrid boundary in one step. It refuses private addresses to avoid cutting off internal systems. It is an illustration for this blueprint and was checked for syntax only; in production it would run with a least-privilege role and be tested in a staging account."));
B(...code([
  "#!/usr/bin/env python3",
  "\"\"\"Contain a malicious source IP on both sides of the hybrid boundary.\"\"\"",
  "import ipaddress",
  "import subprocess",
  "import sys",
  "",
  "import boto3",
  "",
  "NACL_ID = \"acl-0123456789abcdef0\"          # public-subnet NACL (placeholder)",
  "NFT_SET = (\"inet\", \"edge\", \"blocked_v4\")    # set defined in Listing 1",
  "",
  "",
  "def validate(ip: str) -> str:",
  "    \"\"\"Return a canonical public IPv4 string or raise ValueError.\"\"\"",
  "    addr = ipaddress.ip_address(ip)",
  "    if addr.version != 4 or not addr.is_global:",
  "        raise ValueError(f\"refusing to block non-public address: {ip}\")",
  "    return str(addr)",
  "",
  "",
  "def block_on_prem(ip: str) -> None:",
  "    family, table, name = NFT_SET",
  "    subprocess.run(",
  "        [\"nft\", \"add\", \"element\", family, table, name, \"{\", ip, \"}\"],",
  "        check=True,",
  "    )",
  "",
  "",
  "def block_in_cloud(ip: str, rule_no: int) -> None:",
  "    ec2 = boto3.client(\"ec2\")",
  "    ec2.create_network_acl_entry(",
  "        NetworkAclId=NACL_ID, RuleNumber=rule_no, Protocol=\"-1\",",
  "        RuleAction=\"deny\", Egress=False, CidrBlock=f\"{ip}/32\",",
  "    )",
  "",
  "",
  "def contain(ip: str, rule_no: int = 50) -> None:",
  "    clean = validate(ip)",
  "    block_on_prem(clean)",
  "    block_in_cloud(clean, rule_no)",
  "",
  "",
  "if __name__ == \"__main__\":",
  "    contain(sys.argv[1])",
], "Listing 5: SOAR containment action (Python)"));
B(h2("7.5 Operational Metrics"));
B(p("Effectiveness is tracked with mean time to detect (MTTD), mean time to contain (MTTC), percentage of assets with a working host agent, percentage of firewall rules reviewed in the last 90 days, DMARC pass rate, patch compliance, and the number of high-severity cloud misconfigurations open longer than 24 hours."));

// ------------------------------------------------------------ 8 Risk
B(h1("8. Risk Assessment"));
B(h2("8.1 Methodology"));
B(p("Each threat is rated for **likelihood** (1 = rare to 5 = almost certain) and **impact** (1 = minor to 5 = severe) on the basis of the enterprise assets in Table 2, typical attacker behaviour and public incident data. The **risk score** is likelihood multiplied by impact and is grouped into four bands: Low (1-5), Medium (6-11), High (12-19) and Critical (20-25). The score is calculated before controls (inherent risk) and again after the blueprint controls are applied (residual risk). Ratings are the author's professional judgement for the simulated environment and would be recalibrated with real asset values and threat intelligence."));
B(h2("8.2 Risk Register"));
const BAND = { Critical: "F4B6B6", High: "F8CBAD", Medium: "FFF2CC", Low: "E2F0D9" };
B(tcap("Risk register with mitigation controls and residual risk"));
B(table(["ID", "Threat", "L", "I", "Score / rating", "Mitigation controls in this blueprint", "Residual"], [
  ["T1", "Phishing-delivered malware or ransomware", "4", "5", "20 Critical", "Mail gateway (SPF/DKIM/DMARC, AV, URL rewrite), sandbox detonation, EDR with rollback, application allow-listing, immutable backups, user awareness (S6.2-6.7)", "L2 x I4 = 8 Medium"],
  ["T2", "Exploitation of public web app (SQLi, RCE, SSRF) in DMZ or cloud", "4", "4", "16 High", "Reverse proxy + WAF (on-prem and AWS), inline IPS with virtual patching (N1, N5), SG chaining, IMDSv2, patching SLA, rules 1000001-2 (S4-5)", "L2 x I4 = 8 Medium"],
  ["T3", "Lateral movement from compromised endpoint to servers and AD", "3", "5", "15 High", "FW-INT zone rules B3-3 to B3-6, client isolation, NIDS N3, EDR host isolation, LAPS, tiered admin accounts, rule 1000004", "L2 x I4 = 8 Medium"],
  ["T4", "Pivot across the VPN or with stolen credentials between on-prem and cloud", "3", "5", "15 High", "B4 named-pair rules, restricted route advertisement, MFA jump host, IAM least privilege, GuardDuty, N4/N5 inspection", "L2 x I4 = 8 Medium"],
  ["T5", "Cloud misconfiguration (open security group, public bucket, wide IAM)", "4", "4", "16 High", "Infrastructure as code with policy checks, AWS Config rules, Security Hub, S3 Block Public Access, auto-remediation, SCP guardrails", "L2 x I3 = 6 Medium"],
  ["T6", "Data exfiltration or C2 through DNS tunnelling or HTTPS", "3", "4", "12 High", "Egress default deny (B1-10, B5-6/7), DNS Firewall and filtering resolver, proxy TLS inspection, DLP, rule 1000005, flow logs", "L2 x I3 = 6 Medium"],
  ["T7", "Volumetric or application DDoS on public services", "3", "3", "9 Medium", "CDN / AWS Shield, rate-based WAF rules, SYN cookies and connection limits (B1-1), ALB auto scaling, ISP scrubbing agreement", "L2 x I2 = 4 Low"],
  ["T8", "Credential stuffing or brute force on VPN, SSH, RDP, webmail", "4", "3", "12 High", "MFA, no inbound SSH/RDP from Internet (B5-5), VPN rate limits, account lockout, rule 1000003, geo and reputation blocking", "L2 x I2 = 4 Low"],
  ["T9", "Zero-day exploit or previously unseen malware", "2", "5", "10 Medium", "Sandbox detonation, behaviour-based EDR, exploit mitigation, virtual patching, segmentation to limit blast radius, rapid IOC distribution (S6.5)", "L2 x I4 = 8 Medium"],
  ["T10", "Insider misuse or privileged-account abuse", "2", "4", "8 Medium", "RBAC and PAM, jump host with session recording, UEBA in SIEM, DLP, immutable audit logs", "L1 x I4 = 4 Low"],
], [480, 1900, 330, 330, 1000, 4398, 1200], { size: 15, colorCol: { col: 4, map: BAND } }));
B(gap());
B(h2("8.3 Heat Map"));
B(...fig("out/fig4_heatmap.png", 4.5, "Inherent risk heat map: threats T1-T10 plotted by likelihood and impact"));
B(h2("8.4 Interpretation of Results"));
B(...bullets([
  "Before controls, **one risk is Critical (T1), six are High (T2, T3, T4, T5, T6 and T8)** and three are Medium (T7, T9, T10). Phishing-delivered malware dominates because the likelihood is high and the impact reaches every layer.",
  "After the blueprint controls, **no threat remains High or Critical**: seven are Medium (T1, T2, T3, T4, T5, T6, T9) and three are Low (T7, T8, T10). The higher residual Medium risks (T1, T2, T3, T4, T9) involve an adversary that has already passed one layer, which is why segmentation, host sensors and immutable backups are built in.",
  "The largest reductions come from controls that act on **multiple threats at once**: segmentation (T3, T4, T9), EDR and sandboxing (T1, T9), and egress control with DNS filtering (T6).",
  "Zero-day risk (T9) reduces only in impact, not likelihood, as expected: nothing prevents the first unknown exploit, but the blast radius is limited and detection is faster.",
]));

// ------------------------------------------------------------ 9 Validation
B(h1("9. Validation and Testing Plan"));
B(p("A blueprint is only credible if its controls can be tested. Table 21 lists tests that would be run in a lab or staging copy of the environment, with the expected result that proves each control works. Results are recorded in the change record and repeated after every significant rule change."));
B(tcap("Control validation tests"));
B(table(["#", "Control tested", "Method / tool", "Expected result"], [
  ["1", "Perimeter exposure (B1, B5)", "External port scan with Nmap against the edge and ALB addresses", "Only TCP 80/443, 25 and 53 (and VPN ports on FW-EDGE) respond; no other port open"],
  ["2", "Default-deny and DMZ isolation (B1-9, B2-8)", "Attempt connections from a DMZ test host to the user LAN and server VLAN", "All attempts dropped and logged; SIEM raises the DMZ-initiated alert"],
  ["3", "Client isolation (B3-4)", "SMB and RDP connection from one test workstation to another", "Connection blocked; N3 and firewall logs show the attempt"],
  ["4", "Hybrid least routing (B4)", "From a test host in the user LAN ping and connect to 10.20.2.0/24", "No route or traffic dropped; only permitted app-server pairs communicate"],
  ["5", "WAF and IPS web protection", "Send benign SQL-injection and SSRF test strings with curl to a test application", "WAF blocks (HTTP 403); Suricata sids 1000001-2 alert"],
  ["6", "Brute-force detection", "Controlled repeated failed SSH logins to a lab host", "Rule 1000003 fires and SOAR adds the source to the block set"],
  ["7", "Email malware filtering", "Send the industry-standard EICAR antivirus test file and a benign macro-enabled test document", "EICAR blocked at gateway; macro document detonated and quarantined or released per verdict"],
  ["8", "Endpoint response", "Run a safe attack-simulation test (for example Atomic Red Team credential-dump simulation) on a lab endpoint", "EDR alerts, blocks the technique and SOAR isolates the host"],
  ["9", "DMARC", "Send a spoofed message from an external test server claiming the company domain", "Message rejected; appears in DMARC aggregate report"],
  ["10", "Cloud configuration", "Deploy a deliberately open security group in the test account", "AWS Config flags it; auto-remediation closes it within minutes"],
  ["11", "Containment automation (Listing 5)", "Run the script with a test public IP in staging", "IP appears in the nftables set and NACL; private addresses are refused"],
  ["12", "Backup immutability", "Attempt to delete an Object Lock backup with administrator credentials", "Deletion refused until retention ends; restore test succeeds"],
], [450, 2500, 3500, 3188], { size: 16 }));

// ------------------------------------------------------------ 10 Roadmap
B(h1("10. Implementation Roadmap"));
B(p("The blueprint is introduced in four phases so that visibility comes first and enforcement second, which reduces the risk of outages from over-blocking."));
B(tcap("Phased implementation plan"));
B(table(["Phase", "Timeline", "Activities", "Exit criteria"], [
  ["1. Foundation", "Weeks 1-3", "Asset inventory; address plan; segmentation design; log pipeline and SIEM; NTP; central identity and MFA", "All assets listed; logs from firewalls and AD arriving in SIEM"],
  ["2. Boundaries", "Weeks 4-7", "FW-EDGE and FW-INT rule sets in monitor mode then enforce; IPsec tunnels; AWS VPC, security groups, Network Firewall", "B1-B6 rules enforced; default deny active; tunnel failover tested"],
  ["3. Detection and malware", "Weeks 8-10", "Suricata sensors N1-N5; host agents H1-H4; mail gateway, DMARC rollout, sandbox, DNS filtering", "Sensors tuned; DMARC at quarantine; EICAR and simulation tests passed"],
  ["4. Operate and improve", "Weeks 11-12 and ongoing", "SOAR playbooks; correlation rules; purple-team exercise; quarterly rule review; metrics dashboard", "Validation plan completed; residual risk re-scored; handover to SOC"],
], [1500, 1500, 4000, 2638], { size: 16 }));
B(h2("10.1 Operational Considerations"));
B(...bullets([
  "**Skills and ownership:** assign each rule set, sensor group and playbook to a named owner and back-up.",
  "**Cost control:** open-source components (Suricata, Wazuh, ModSecurity) lower licence costs; cloud costs for Traffic Mirroring and Network Firewall are controlled by mirroring only the app and database tiers and by retention policies.",
  "**Availability:** HA pair for FW-EDGE, two VPN tunnels, multi-AZ in AWS; inline sensors fail-open.",
  "**Compliance evidence:** configuration repositories, rule review records and test results provide audit evidence.",
]));

// ------------------------------------------------------------ 11 Standards
B(h1("11. Alignment with Standards and Frameworks"));
B(tcap("Mapping of blueprint controls to NIST CSF 2.0 and CIS Controls v8"));
B(table(["NIST CSF 2.0 function", "Blueprint elements", "CIS Controls v8"], [
  ["Govern", "Design principles, policy-as-code, rule ownership and review, metrics", "Control 3 (data protection governance), Control 17 (incident response management)"],
  ["Identify", "Asset and data classification (Table 2), threat gap analysis, risk register", "Control 1 (inventory of assets), Control 2 (software inventory), Control 7 (vulnerability management)"],
  ["Protect", "Segmentation, firewall rule sets B1-B6, MFA, hardening, email and web protection, EDR, encryption, backups", "Controls 3, 4, 5, 6, 9, 10, 11, 12, 14"],
  ["Detect", "NIDS/NIPS N1-N5, host agents H1-H4, SIEM correlation, GuardDuty, flow logs", "Controls 8 (audit logs), 13 (network monitoring and defense)"],
  ["Respond", "Containment automation, IR flow, host isolation, retraction of malicious email", "Control 17 (incident response)"],
  ["Recover", "Immutable backups, restore tests, rebuild from clean images, post-incident review", "Control 11 (data recovery)"],
], [1900, 4600, 3138], { size: 16 }));
B(p("The firewall design follows NIST SP 800-41 (firewall policy), the IDS/IPS design follows NIST SP 800-94, the malware strategy follows NIST SP 800-83, the verification-based access model follows NIST SP 800-207 (zero trust), and the response process follows NIST SP 800-61."));

// ------------------------------------------------------------ 12 Conclusion
B(h1("12. Conclusion, Limitations and Future Work"));
B(h2("12.1 Conclusion"));
B(p("This project delivered a complete, internally consistent defense blueprint for a hybrid cloud enterprise. The topology divides the environment into zones of graduated trust with six explicit boundaries. Firewall rule sets using stateful inspection and application-layer filtering protect each boundary and are expressed as reusable code. A hybrid IDS/IPS design places inline sensors at the edges, passive sensors at internal and cloud choke points, and host agents on every capable asset. A multi-stage malware strategy combines email, web, endpoint and sandbox controls with a feedback loop. A SOC model joins everything into one correlated view with automated containment. The risk analysis shows that the controls reduce all ten assessed threats to Medium or Low (seven Medium, three Low)."));
B(p("The central lesson of the design is that each layer is intentionally incomplete: the WAF misses an unknown payload, the IPS misses encrypted traffic, the sandbox misses an evasive sample, and the endpoint agent misses an unmanaged device. Effective security comes from arranging the layers so that the weakness of one is the strength of another."));
B(h2("12.2 Limitations"));
B(...bullets([
  "The environment is simulated; the blueprint was not deployed or load-tested, so throughput, false-positive rates and costs are estimates.",
  "Risk scores are expert judgements and should be recalibrated with real asset values, incident history and threat intelligence.",
  "Configuration listings are reference implementations; product syntax and managed-service features change over time and must be checked against current vendor documentation.",
]));
B(h2("12.3 Future Work"));
B(...bullets([
  "Extend the design to multi-cloud (Azure or GCP) and to containers and Kubernetes network policy.",
  "Add identity-aware micro-segmentation and device-posture-based access (full zero-trust network access).",
  "Build an automated test lab that replays attacks (adversary emulation) after each rule change and reports coverage against MITRE ATT&CK.",
  "Apply machine-learning anomaly detection to flow and DNS data and measure its benefit against signature-based rules.",
]));

// ------------------------------------------------------------ References
B(h1("References"));
const refs = [
  "NIST, SP 800-41 Rev. 1: Guidelines on Firewalls and Firewall Policy, 2009.",
  "NIST, SP 800-94: Guide to Intrusion Detection and Prevention Systems (IDPS), 2007.",
  "NIST, SP 800-83 Rev. 1: Guide to Malware Incident Prevention and Handling for Desktops and Laptops, 2013.",
  "NIST, SP 800-207: Zero Trust Architecture, 2020.",
  "NIST, SP 800-61: Computer Security Incident Handling Guide.",
  "NIST, Cybersecurity Framework (CSF) 2.0, 2024.",
  "Center for Internet Security, CIS Critical Security Controls v8 and CIS Benchmarks.",
  "MITRE, ATT&CK Knowledge Base for Enterprise.",
  "OWASP, Top 10 Web Application Security Risks and Core Rule Set (CRS) project.",
  "Open Information Security Foundation, Suricata User Guide (rules, EVE JSON, NFQUEUE and IPS mode).",
  "Netfilter Project, nftables documentation and wiki.",
  "Wazuh Inc., Wazuh Documentation (agents, rules, active response).",
  "Amazon Web Services, AWS Well-Architected Framework, Security Pillar; documentation for VPC security groups, Network ACLs, Traffic Mirroring, Network Firewall, WAF, GuardDuty, S3 Object Lock and Systems Manager.",
  "IETF, RFC 7208: Sender Policy Framework (SPF); RFC 6376: DomainKeys Identified Mail (DKIM); RFC 7489: DMARC.",
  "IETF, RFC 4301: Security Architecture for the Internet Protocol; RFC 7296: Internet Key Exchange Protocol Version 2 (IKEv2).",
];
B(...numbered(refs, "refs"));

// ------------------------------------------------------------ assemble
const numCfg = (ref, fmt, text) => ({ reference: ref, levels: [{ level: 0, format: fmt, text, alignment: AlignmentType.LEFT,
  style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] });
const styles = {
  default: { document: { run: { font: M.FONT, size: 21 } } },
  paragraphStyles: [
    { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: M.FONT, size: 34, bold: true, color: M.NAVY },
      paragraph: { spacing: { before: 120, after: 200 }, keepNext: true, outlineLevel: 0,
        border: { bottom: { style: "single", size: 8, color: M.ACCENT, space: 4 } } } },
    { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: M.FONT, size: 26, bold: true, color: M.ACCENT },
      paragraph: { spacing: { before: 240, after: 100 }, keepNext: true, outlineLevel: 1 } },
    { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
      run: { font: M.FONT, size: 22, bold: true, color: M.NAVY },
      paragraph: { spacing: { before: 200, after: 80 }, keepNext: true, outlineLevel: 2 } },
  ],
};
const portrait = (children, extra = {}) => ({
  properties: { page: { size: { width: M.A4W, height: M.A4H }, margin: { top: M.MARGIN, bottom: M.MARGIN, left: M.MARGIN, right: M.MARGIN } }, ...extra },
  headers: { default: M.mkHeader() }, footers: { default: M.mkFooter() }, children });
const landscape = (children) => ({
  properties: { page: { size: { width: M.A4W, height: M.A4H, orientation: PageOrientation.LANDSCAPE }, margin: { top: 1000, bottom: 900, left: 1000, right: 1000 } } },
  headers: { default: M.mkHeaderL() }, footers: { default: M.mkFooterL() }, children });

const coverSection = { properties: { page: { size: { width: M.A4W, height: M.A4H }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 }, borders: {
  pageBorders: { display: "allPages", offsetFrom: "page" },
  pageBorderTop: { style: "double", size: 12, color: M.NAVY, space: 24 }, pageBorderBottom: { style: "double", size: 12, color: M.NAVY, space: 24 },
  pageBorderLeft: { style: "double", size: 12, color: M.NAVY, space: 24 }, pageBorderRight: { style: "double", size: 12, color: M.NAVY, space: 24 } } } },
  children: M.cover };

const doc = new Document({
  creator: "Prajapati Narayan Babanprasad", title: "Layered Defense Blueprint for Hybrid Cloud Networks",
  description: "T.Y.B.Sc. Computer Science project report",
  styles,
  numbering: { config: [
    { reference: "bul", levels: [{ level: 0, format: LevelFormat.BULLET, text: "\u2022", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
    numCfg("num1", LevelFormat.DECIMAL, "%1."), numCfg("num2", LevelFormat.DECIMAL, "%1."), { reference: "refs", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "[%1]", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 760, hanging: 600 } } } }] },
  ] },
  sections: [
    coverSection,
    portrait([...M.front, ...M.tocBlock(), ...M.body1]),
    landscape(M.topoSection),
    portrait(out),
  ],
});
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync("Layered_Defense_Blueprint.docx", buf); console.log("docx written"); });
fs.writeFileSync("headings.json", JSON.stringify(headings.filter((h) => h.lvl <= 2).map((h) => h.t)));
