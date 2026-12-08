const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun, Header, Footer,
  AlignmentType, PageOrientation, LevelFormat, HeadingLevel, BorderStyle, WidthType, ShadingType,
  PageNumber, PageBreak, TabStopType, TabStopPosition,
} = require("docx");

const FONT = "Arial";
const NAVY = "1F3864", ACCENT = "2E75B6", GREY = "F2F2F2";
const TOC_FILE = "toc.json";
const tocPages = fs.existsSync(TOC_FILE) ? JSON.parse(fs.readFileSync(TOC_FILE)) : {};

const A4W = 11906, A4H = 16838, MARGIN = 1134; // 2 cm
const CW = A4W - 2 * MARGIN; // 9638 content width (portrait)

// ---------------------------------------------------------------- helpers
function runs(text, base = {}) {
  // **bold** and `code` inline markup
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const tok = m[0];
    if (tok.startsWith("**")) out.push(new TextRun({ text: tok.slice(2, -2), bold: true, ...base }));
    else out.push(new TextRun({ text: tok.slice(1, -1), font: "Consolas", size: (base.size || 22) - 2, ...base, font: "Consolas" }));
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}
const p = (t, o = {}) => new Paragraph({ children: runs(t, o.run || {}), alignment: o.align || AlignmentType.JUSTIFIED,
  spacing: { after: o.after ?? 120, line: 288 }, keepNext: o.keepNext, indent: o.indent });
const bullets = (items, ref = "bul") => items.map((t) => new Paragraph({ numbering: { reference: ref, level: 0 },
  children: runs(t), spacing: { after: 60, line: 276 }, alignment: AlignmentType.LEFT }));
const numbered = (items, ref) => items.map((t) => new Paragraph({ numbering: { reference: ref, level: 0 },
  children: runs(t), spacing: { after: 60, line: 276 }, alignment: AlignmentType.LEFT }));

const headings = []; // collected for TOC
const h1 = (t, pageBreak = true) => { headings.push({ lvl: 1, t });
  return new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: pageBreak, children: [new TextRun(t)] }); };
const h2 = (t) => { headings.push({ lvl: 2, t }); return new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] }); };
const h3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });

let tableNo = 0, figNo = 0;
const tcap = (t) => new Paragraph({ keepNext: true, spacing: { before: 160, after: 80 }, alignment: AlignmentType.LEFT,
  children: [new TextRun({ text: `Table ${++tableNo}: `, bold: true, size: 20, color: NAVY }), new TextRun({ text: t, size: 20, color: NAVY })] });
const fcap = (t) => new Paragraph({ spacing: { before: 80, after: 200 }, alignment: AlignmentType.CENTER,
  children: [new TextRun({ text: `Figure ${++figNo}: `, bold: true, italics: true, size: 20 }), new TextRun({ text: t, italics: true, size: 20 })] });

const thin = { style: BorderStyle.SINGLE, size: 4, color: "A6A6A6" };
const borders = { top: thin, bottom: thin, left: thin, right: thin };
function table(headers, rows, widths, o = {}) {
  const fs = o.size || 17;
  const total = widths.reduce((a, b) => a + b, 0);
  const cell = (text, w, head, i, ri) => new TableCell({
    borders, width: { size: w, type: WidthType.DXA },
    shading: head ? { fill: NAVY, type: ShadingType.CLEAR, color: "auto" }
      : (o.colorCol && o.colorCol.col === i && Object.keys(o.colorCol.map).find((k) => String(text).includes(k))) ?
        { fill: o.colorCol.map[Object.keys(o.colorCol.map).find((k) => String(text).includes(k))], type: ShadingType.CLEAR, color: "auto" }
        : (ri % 2 ? { fill: GREY, type: ShadingType.CLEAR, color: "auto" } : undefined),
    margins: { top: 50, bottom: 50, left: 80, right: 80 },
    children: String(text).split("\n").map((line) => new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 20 },
      children: head ? [new TextRun({ text: line, bold: true, color: "FFFFFF", size: fs })] : runs(line, { size: fs }) })),
  });
  return new Table({
    width: { size: total, type: WidthType.DXA }, columnWidths: widths,
    rows: [new TableRow({ tableHeader: true, cantSplit: true, children: headers.map((h, i) => cell(h, widths[i], true, i, 0)) }),
      ...rows.map((r, ri) => new TableRow({ cantSplit: true, children: r.map((c, i) => cell(c, widths[i], false, i, ri)) }))],
  });
}
const gap = () => new Paragraph({ spacing: { after: 120 }, children: [] });

function code(lines, caption) {
  const out = [];
  if (caption) out.push(new Paragraph({ keepNext: true, spacing: { before: 120, after: 60 }, alignment: AlignmentType.LEFT,
    children: [new TextRun({ text: caption, bold: true, size: 19, color: NAVY })] }));
  lines.forEach((ln, i) => out.push(new Paragraph({
    spacing: { after: 0, line: 240 }, alignment: AlignmentType.LEFT, keepLines: true, keepNext: i < lines.length - 1,
    shading: { fill: "F4F6F8", type: ShadingType.CLEAR, color: "auto" },
    border: { left: { style: BorderStyle.SINGLE, size: 12, color: ACCENT, space: 6 } },
    indent: { left: 120 },
    children: [new TextRun({ text: ln === "" ? " " : ln, font: "Consolas", size: 16 })] })));
  out.push(new Paragraph({ spacing: { after: 140 }, children: [] }));
  return out;
}

function figure(file, wIn, hIn, caption) {
  const data = fs.readFileSync(file);
  return [new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 40 }, keepNext: true,
    children: [new ImageRun({ type: "png", data, transformation: { width: Math.round(wIn * 96), height: Math.round(hIn * 96) },
      altText: { title: caption, description: caption, name: caption } })] }), fcap(caption)];
}
function pngSize(file) { const b = fs.readFileSync(file); return [b.readUInt32BE(16), b.readUInt32BE(20)]; }
function fig(file, maxW, caption) { const [w, h] = pngSize(file); return figure(file, maxW, maxW * h / w, caption); }

// ---------------------------------------------------------------- header / footer
const mkHeader = () => new Header({ children: [new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 0 },
  border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: ACCENT, space: 4 } },
  children: [new TextRun({ text: "Layered Defense Blueprint for Hybrid Cloud Networks", size: 17, color: "595959" })] })] });
const mkFooter = () => new Footer({ children: [new Paragraph({
  tabStops: [{ type: TabStopType.RIGHT, position: 9638 }], spacing: { after: 0 },
  border: { top: { style: BorderStyle.SINGLE, size: 6, color: ACCENT, space: 4 } },
  children: [new TextRun({ text: "VIVA College, Virar  |  T.Y.B.Sc. Computer Science  |  2026-27", size: 16, color: "595959" }),
    new TextRun({ text: "\tPage ", size: 16, color: "595959" }), new TextRun({ children: [PageNumber.CURRENT], size: 16, color: "595959" })] })] });
const mkHeaderL = () => new Header({ children: [new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 0 },
  border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: ACCENT, space: 4 } },
  children: [new TextRun({ text: "Layered Defense Blueprint for Hybrid Cloud Networks", size: 17, color: "595959" })] })] });
const mkFooterL = () => new Footer({ children: [new Paragraph({
  tabStops: [{ type: TabStopType.RIGHT, position: 14000 }], spacing: { after: 0 },
  border: { top: { style: BorderStyle.SINGLE, size: 6, color: ACCENT, space: 4 } },
  children: [new TextRun({ text: "VIVA College, Virar  |  T.Y.B.Sc. Computer Science  |  2026-27", size: 16, color: "595959" }),
    new TextRun({ text: "\tPage ", size: 16, color: "595959" }), new TextRun({ children: [PageNumber.CURRENT], size: 16, color: "595959" })] })] });

// ---------------------------------------------------------------- COVER
const centre = (text, size, o = {}) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: o.before || 0, after: o.after ?? 120 },
  children: [new TextRun({ text, size, bold: o.bold, color: o.color || "000000", italics: o.italics })] });
const cover = [
  centre("UNIVERSITY OF MUMBAI", 28, { bold: true, color: NAVY, before: 200 }),
  centre("VIVA College of Arts, Commerce, Science & Management", 24, { bold: true, after: 40 }),
  centre("Virar (West)", 22, { after: 400 }),
  new Paragraph({ border: { bottom: { style: BorderStyle.SINGLE, size: 12, color: ACCENT, space: 1 } }, spacing: { after: 400 }, children: [] }),
  centre("T.Y.B.Sc. COMPUTER SCIENCE  -  SEMESTER V", 24, { bold: true, after: 500 }),
  centre("PROJECT REPORT ON", 24, { color: "595959", after: 200 }),
  centre("Layered Defense Blueprint", 52, { bold: true, color: NAVY, after: 40 }),
  centre("for Hybrid Cloud Networks", 44, { bold: true, color: ACCENT, after: 200 }),
  centre("Integrating Firewalls, Intrusion Detection / Prevention and Malware Defense", 22, { italics: true, after: 700 }),
  new Paragraph({ border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: "A6A6A6", space: 1 } }, spacing: { after: 300 }, children: [] }),
  centre("Submitted by", 22, { color: "595959", after: 80 }),
  centre("PRAJAPATI NARAYAN BABANPRASAD", 28, { bold: true, after: 40 }),
  centre("Roll No: 82", 24, { after: 300 }),
  centre("Under the guidance of", 22, { color: "595959", after: 80 }),
  centre("Dr. Binita Thakkar", 26, { bold: true, after: 400 }),
  centre("Academic Year 2026 - 2027", 24, { bold: true }),
];

// ---------------------------------------------------------------- FRONT MATTER
const front = [
  new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: false, children: [new TextRun("Declaration")] }),
  p("I, Prajapati Narayan Babanprasad, a student of T.Y.B.Sc. Computer Science (Semester V) at VIVA College, Virar, University of Mumbai, hereby declare that this project report titled **\"Layered Defense Blueprint for Hybrid Cloud Networks\"** is the result of my own work, carried out during the academic year 2026-27 under the guidance of Dr. Binita Thakkar."),
  p("The network environment described in this report is a simulated enterprise created for academic purposes. All IP addresses, host names and organisation names are fictitious or taken from reserved documentation ranges. All standards, frameworks and tools used as references have been acknowledged in the References section."),
  new Paragraph({ spacing: { before: 600 }, alignment: AlignmentType.RIGHT, children: [new TextRun({ text: "Prajapati Narayan Babanprasad", bold: true })] }),
  new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun("Roll No: 82")] }),
  new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: true, children: [new TextRun("Acknowledgement")] }),
  p("I would like to express my sincere gratitude to my project guide, **Dr. Binita Thakkar**, for her guidance, encouragement and constructive feedback throughout the preparation of this project. I am also thankful to the Department of Computer Science, VIVA College, for providing the academic environment and resources needed to complete this work."),
  p("I further acknowledge the openly published work of NIST, the Center for Internet Security, the Open Information Security Foundation (Suricata), Wazuh, OWASP and Amazon Web Services documentation, which formed the technical foundation of this blueprint."),
  new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: true, children: [new TextRun("Abstract")] }),
  p("Most organisations no longer run a single, well-defined network. Applications are split between a data centre and one or more public clouds, and attackers deliberately target the seams between them: inconsistent firewall policy, flat VPN routing, unmonitored east-west traffic and mismatched identity controls. This project presents a **layered defense blueprint** for a simulated hybrid enterprise whose on-premises network (DMZ, user, server and management subnets) is connected to an AWS Virtual Private Cloud by an IPsec VPN."),
  p("The blueprint contains: (1) a segmented topology with six explicit trust boundaries; (2) stateful and application-layer firewall rule sets for every boundary, with reference implementations in nftables and AWS CloudFormation; (3) a hybrid IDS/IPS design that places five network sensors and four host agents and justifies each placement; (4) a malware defense strategy spanning endpoints, email, web, cloud workloads and a sandbox for zero-day threats; (5) a SOC integration and automated-containment model; and (6) a ten-item risk register scored by likelihood and impact, with inherent and residual ratings. A validation plan, an implementation roadmap and an alignment with NIST CSF 2.0 and CIS Controls v8 complete the document."),
  p("**Keywords:** hybrid cloud security, defense in depth, network segmentation, NGFW, IDS/IPS, Suricata, EDR, sandboxing, DMARC, AWS VPC, risk assessment, SOC."),
];

function tocBlock() {
  const items = headings.filter((h) => h.lvl <= 2);
  const out = [new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: true, children: [new TextRun("Table of Contents")] })];
  items.forEach((h) => out.push(new Paragraph({
    tabStops: [{ type: TabStopType.RIGHT, position: 9638, leader: "dot" }],
    spacing: { after: h.lvl === 1 ? 50 : 20, before: h.lvl === 1 ? 80 : 0, line: 252 }, indent: { left: h.lvl === 1 ? 0 : 400 },
    children: [new TextRun({ text: h.t, bold: h.lvl === 1, size: h.lvl === 1 ? 21 : 19 }),
      new TextRun({ text: "\t" + (tocPages[h.t] ?? "00"), bold: h.lvl === 1, size: h.lvl === 1 ? 21 : 19 })] })));
  return out;
}

// ---------------------------------------------------------------- BODY (part 1)
const body1 = [];
const B = (...x) => x.flat().forEach((e) => body1.push(e));

B(h1("1. Introduction"));
B(h2("1.1 Background and Problem Statement"));
B(p("Hybrid cloud networks combine on-premises infrastructure with public-cloud resources, and they are now the default architecture for medium and large enterprises. The benefit is flexibility; the risk is that two very different security models have to behave as one. Firewalls in the data centre are configured by network engineers using IP addresses and VLANs, while cloud controls are configured by developers using security groups, IAM policies and infrastructure-as-code. When these two worlds are not designed together, **gaps appear between them**, and attackers exploit those gaps because they are rarely monitored."));
B(p("Typical examples are a site-to-site VPN that routes the entire corporate LAN into the cloud, a security group that allows administration from \"anywhere inside the VPN\", cloud workloads that have no host sensors, or malware that arrives by email on-premises and then moves laterally into cloud databases. No single product removes all of these risks. Security has to be delivered by a **coherent architecture in which each layer compensates for the weaknesses of the others**."));
B(h2("1.2 Objectives"));
B(...bullets([
  "Design a hybrid topology with a DMZ, internal subnets and a cloud VPC, and define every trust boundary between them.",
  "Specify firewall policy for each boundary, using stateful inspection and application-layer filtering.",
  "Propose an IDS/IPS deployment (network-based and host-based), with clear justification for sensor placement.",
  "Define a malware defense strategy covering endpoints, email, web, cloud workloads and sandboxing of zero-day threats.",
  "Assess at least five threats using a likelihood-impact method and map each to a control in the blueprint.",
  "Show how a SOC can operate the whole design as one system with automated, cross-boundary response.",
]));
B(h2("1.3 Scope and Assumptions"));
B(p("The blueprint is a design and configuration deliverable for a simulated enterprise. It is not deployed on live infrastructure, so effectiveness claims are based on standards, vendor documentation and recognised practice rather than measured results. Configuration snippets are reference implementations intended to be adapted and tested before production use. Product names (Suricata, Wazuh, AWS services, and so on) are examples; equivalent products can be substituted without changing the architecture."));
B(h2("1.4 Requirement Traceability"));
B(p("Table 1 shows where each implementation requirement of the assignment is satisfied in this report."));
B(tcap("Assignment requirements mapped to report sections"));
B(table(["#", "Requirement", "Where addressed", "Deliverable"], [
  ["1", "Network topology diagram with DMZ, internal subnets and cloud VPC", "Section 3, Figure 2 (and draw.io source file)", "Annotated diagram, zone table, boundary table"],
  ["2", "Firewall rules for each boundary (stateful + application-layer)", "Section 4", "Six rule sets (B1-B6), nftables and CloudFormation code"],
  ["3", "IDS/IPS deployment, NIDS vs HIDS, placement justified", "Section 5", "Comparison table, 9-sensor placement table, Suricata rules"],
  ["4", "Malware defense: endpoint, email, sandboxing for zero-day", "Section 6", "Layered pipeline, DMARC records, sandbox workflow"],
  ["5", "Risk table with at least five threats, likelihood, impact, mitigation", "Section 8", "10-threat register, heat map, residual ratings"],
], [450, 3300, 2900, 2988]));
B(gap());

// ------------------------------------------------ Section 2
B(h1("2. Case Study Environment and Security Requirements", false));
B(h2("2.1 The Simulated Enterprise"));
B(p("The blueprint is built around a fictitious company, **Meridian Logistics Pvt. Ltd.**, with about 450 employees, one head-office data centre and one AWS account. The company runs a public customer-tracking portal, a corporate email service, an ERP system and a file service. To scale the portal for seasonal traffic, its web application tier and a reporting database have been moved to AWS, while the ERP system and Active Directory remain on-premises. The two sides are linked by an IPsec VPN, and a backup copy of critical data is stored in an S3 bucket in the cloud."));
B(h2("2.2 Assets and Security Objectives"));
B(tcap("Key assets, location and security objective"));
B(table(["Asset", "Location", "Classification", "Primary objective"], [
  ["Customer portal (web + app tier)", "DMZ proxy, AWS app subnet", "Public / Internal", "Availability, integrity"],
  ["ERP system and database", "On-prem server VLAN", "Confidential", "Confidentiality, integrity"],
  ["Active Directory / DNS", "On-prem server VLAN", "Critical", "Integrity, availability"],
  ["Email and calendar", "DMZ gateway, on-prem mail server", "Confidential", "Confidentiality, malware-free"],
  ["Reporting database (RDS)", "AWS private data subnet", "Confidential", "Confidentiality, encryption"],
  ["Backups", "On-prem server, S3 (Object Lock)", "Confidential", "Integrity, recoverability"],
  ["SIEM, EDR console, sandbox", "On-prem management subnet", "Critical", "Integrity, availability"],
], [2900, 2900, 1700, 2138]));
B(h2("2.3 Where Hybrid Networks Fail: Boundary Gaps"));
B(p("The assignment highlights that attackers exploit the gaps between on-premises and cloud segments. Table 3 lists the gaps considered in this design and the design response, so the reader can trace each weakness to a control."));
B(tcap("Hybrid boundary gaps and design response"));
B(table(["Typical gap", "How attackers exploit it", "Design response in this blueprint"], [
  ["Flat VPN routing (whole LAN reachable from VPC)", "Compromised cloud host pivots to on-prem servers", "Route only required prefixes; B4 rule set permits named host pairs and ports; no transitive routing"],
  ["Different policy languages (iptables vs security groups)", "Rules drift; one side is more permissive", "Same policy intent expressed as code on both sides; quarterly rule review; shared object names"],
  ["No visibility of cloud east-west traffic", "Lateral movement goes unseen", "VPC Traffic Mirroring to Suricata; host agents on every instance; VPC Flow Logs to SIEM"],
  ["Identity sprawl (local accounts, shared keys)", "Stolen credentials work on both sides", "Central SSO + MFA, jump host, IAM least privilege, no inbound SSH/RDP from Internet"],
  ["Email and web as the common entry point", "Malware lands on-prem, then moves to cloud", "Mail gateway, sandbox, EDR and segmentation applied before the VPN boundary"],
  ["Inconsistent logging", "Incident timeline cannot be reconstructed", "Single SIEM ingesting firewall, IDS, EDR, CloudTrail and DNS logs with synchronised time (NTP)"],
], [2700, 2900, 4038]));
B(h2("2.4 Design Principles"));
B(...bullets([
  "**Defense in depth:** no single control is trusted; every layer assumes the previous one has failed (Figure 1).",
  "**Default deny:** every firewall and security group ends with an explicit deny-and-log rule; allowed flows are named.",
  "**Least privilege and least routing:** hosts, users, services and network paths get only what they need.",
  "**Zero-trust verification:** location inside the VPN or LAN does not grant trust; identity and device posture are checked (NIST SP 800-207).",
  "**Assume breach:** segmentation, host sensors and immutable backups limit the blast radius if a layer is bypassed.",
  "**Policy as code and single-pane visibility:** controls are versioned and testable; all telemetry reaches one SIEM.",
]));
B(...fig("out/fig2_layers.png", 6.0, "Seven defense-in-depth layers used in the blueprint"));

// ================================================== LANDSCAPE: topology
const topoSection = [
  new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: false, spacing: { before: 0, after: 80 },
    children: [new TextRun("3. Network Architecture and Segmentation")] }),
  new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 60 }, children: runs("**Figure 2** shows the complete hybrid topology. The editable draw.io source is supplied as a separate file (`hybrid_cloud_topology.drawio`).", { size: 20 }) }),
  ...figure("out/fig1_topology.png", 8.6, 8.6 * 8 / 12.5, "Hybrid cloud network topology with DMZ, internal subnets, AWS VPC, trust boundaries (B1-B6) and sensors"),
];
headings.push({ lvl: 1, t: "3. Network Architecture and Segmentation" });
// correct the Figure counter so the caption above ("Figure 2") matches: fig numbering handled by order (layers=1, topology=2)

module.exports = { body1, topoSection, front, cover, tocBlock, headings, B, h1, h2, h3, p, bullets, numbered, table, tcap, fcap, code, fig, gap,
  mkHeader, mkFooter, mkHeaderL, mkFooterL, CW, A4W, A4H, MARGIN, FONT, NAVY, ACCENT, GREY, runs };
