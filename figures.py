#!/usr/bin/env python3
"""Generate all figures for the Layered Defense Blueprint report.

Outputs (in ./out):
    fig1_topology.png      hybrid cloud topology (also exported as draw.io XML)
    fig2_layers.png        defence-in-depth layers
    fig3_malware_flow.png  malware / zero-day defence pipeline
    fig4_heatmap.png       5x5 risk heat map with the risk register plotted
    hybrid_cloud_topology.drawio  editable draw.io version of figure 1
"""
import os
from xml.sax.saxutils import escape

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Ellipse, Circle, Rectangle

plt.rcParams["font.family"] = "Liberation Sans"
OUT = "out"
os.makedirs(OUT, exist_ok=True)

# ---------------------------------------------------------------- palette
C = {
    "internet": ("#e8eaf6", "#3949ab"),
    "fw": ("#ffe0b2", "#e65100"),
    "dmz": ("#fff8e1", "#ef6c00"),
    "dmzbox": ("#ffffff", "#ef6c00"),
    "user": ("#e3f2fd", "#1565c0"),
    "server": ("#e8f5e9", "#2e7d32"),
    "mgmt": ("#f3e5f5", "#6a1b9a"),
    "onprem": ("#fafafa", "#455a64"),
    "cloud": ("#e1f5fe", "#0277bd"),
    "cloudbox": ("#ffffff", "#0277bd"),
    "vgw": ("#ffe0b2", "#e65100"),
    "inner": ("#ffffff", "#607d8b"),
}
N_COL, H_COL, B_COL = "#6a1b9a", "#2e7d32", "#c62828"

# ================================================================ FIGURE 1
# Each element: (id, kind, x0, y0, x1, y1, label, fontsize, bold, dashed)
ELEMENTS = [
    ("onprem", "onprem", 2, 7, 94, 81, "", 0, False, True),
    ("cloud", "cloud", 100, 7, 148, 81, "", 0, False, True),
    ("fw_edge", "fw", 28, 68, 68, 78,
     "FW-EDGE  (NGFW, HA pair)\nStateful + App-ID / URL filtering + inline IPS + RA-VPN", 8, True, False),
    ("fw_int", "fw", 46, 48, 90, 57,
     "FW-INT  (internal segmentation firewall)\nZone-based policy  |  east-west IDS tap", 8, True, False),
    ("dmz", "dmz", 4, 38, 42, 63, "", 0, False, True),
    ("rp", "dmzbox", 6, 50, 22, 58, "Reverse proxy\n+ WAF  .10", 7.5, False, False),
    ("mg", "dmzbox", 24, 50, 40, 58, "Mail security\ngateway  .20", 7.5, False, False),
    ("dns", "dmzbox", 6, 40, 22, 48, "External DNS\n(RRL)  .30", 7.5, False, False),
    ("px", "dmzbox", 24, 40, 40, 48, "Secure web\nproxy  .40", 7.5, False, False),
    ("user", "user", 6, 9, 32, 34, "", 0, False, True),
    ("user_in", "inner", 8, 11, 30, 26, "Employee endpoints\nEDR + host firewall\nVLAN 20, 802.1X", 7.5, False, False),
    ("server", "server", 35, 9, 62, 34, "", 0, False, True),
    ("server_in", "inner", 37, 11, 60, 26, "AD/DNS, ERP/App, File, DB\nBackup server\nHIDS agents (Wazuh)", 7.5, False, False),
    ("mgmt", "mgmt", 65, 9, 92, 34, "", 0, False, True),
    ("mgmt_in", "inner", 67, 11, 90, 26, "SIEM, EDR console\nMalware sandbox\nJump host + MFA", 7.5, False, False),
    ("vgw", "vgw", 97, 62, 111, 72, "VGW /\nTGW", 8, True, False),
    ("public", "cloud", 113, 58, 146, 76, "", 0, False, True),
    ("alb", "cloudbox", 115, 60, 144, 70, "IGW  ->  ALB + AWS WAF\nNAT gateway (egress)", 7.5, False, False),
    ("inspect", "cloudbox", 104, 48, 146, 56, "Inspection subnet: AWS Network Firewall (IPS + domain filtering)", 7.5, False, False),
    ("app", "cloud", 104, 34, 146, 46, "", 0, False, True),
    ("app_in", "cloudbox", 106, 36, 144, 42, "App tier (EC2/ECS), security-group chained, HIDS agent", 7.5, False, False),
    ("data", "cloud", 104, 20, 146, 32, "", 0, False, True),
    ("data_in", "cloudbox", 106, 22, 144, 28, "RDS, S3 endpoints, KMS encryption", 7.5, False, False),
    ("sec", "cloud", 104, 9, 146, 18, "", 0, False, True),
    ("sec_in", "cloudbox", 106, 10.2, 144, 14.6, "Suricata IDS (Traffic Mirroring), GuardDuty, Flow Logs", 7.5, False, False),
]
ZONE_LABELS = [  # (x, y, text, colour)
    (3.5, 79, "ON-PREMISES ENTERPRISE  10.10.0.0/16", "#455a64"),
    (101.5, 79, "AWS CLOUD  -  VPC 10.20.0.0/16", "#0277bd"),
    (5.5, 60.6, "DMZ  10.10.10.0/24", "#ef6c00"),
    (7, 31.6, "USER LAN  10.10.20.0/24", "#1565c0"),
    (36, 31.6, "SERVER VLAN  10.10.30.0/24", "#2e7d32"),
    (66, 31.6, "MGMT / SOC  10.10.99.0/24", "#6a1b9a"),
    (114.5, 73.7, "Public subnet  10.20.1.0/24", "#0277bd"),
    (105.5, 43.7, "Private app subnet  10.20.2.0/24", "#0277bd"),
    (105.5, 29.7, "Private data subnet  10.20.3.0/24", "#0277bd"),
    (105.5, 16.2, "Security subnet  10.20.99.0/24", "#0277bd"),
]
# polylines: (points, both_arrows, colour, width, dashed)
EDGES = [
    ([(60, 87.3), (60, 78)], True, "#37474f", 1.8, False),
    ([(34, 68), (34, 63)], True, "#37474f", 1.8, False),
    ([(58, 68), (58, 57)], True, "#37474f", 1.8, False),
    ([(52, 48), (52, 36.5)], False, "#37474f", 1.8, False),
    ([(19, 36.5), (78, 36.5)], False, "#37474f", 1.8, False),
    ([(19, 36.5), (19, 34)], True, "#37474f", 1.8, False),
    ([(48, 36.5), (48, 34)], True, "#37474f", 1.8, False),
    ([(78, 36.5), (78, 34)], True, "#37474f", 1.8, False),
    ([(68, 70), (97, 70)], True, "#e65100", 3.4, False),
    ([(104, 62), (104, 56)], True, "#37474f", 1.8, False),
    ([(89, 90.5), (130, 90.5), (130, 76)], True, "#37474f", 1.8, False),
    ([(125, 58), (125, 56)], True, "#37474f", 1.8, False),
    ([(125, 48), (125, 46)], True, "#37474f", 1.8, False),
    ([(125, 34), (125, 32)], True, "#37474f", 1.8, False),
]
BOUNDARIES = [("B1", 60, 82.6), ("B2", 34, 65.5), ("B3", 52, 42), ("B4", 82.5, 67),
              ("B5", 130, 84), ("B6", 135, 47)]
SENSORS_N = [("N1", 68, 78), ("N2", 42, 49), ("N3", 62, 22), ("N4", 146, 16.5), ("N5", 146, 52)]
SENSORS_H = [("H1", 42, 62), ("H2", 32, 33.5), ("H3", 62, 33.5), ("H4", 146, 46)]


def draw_edge(ax, pts, both, colour, width, dashed):
    xs, ys = zip(*pts)
    ax.plot(xs, ys, color=colour, lw=width, ls="--" if dashed else "-",
            solid_capstyle="butt", zorder=3)
    arrow = dict(arrowstyle="-|>", color=colour, lw=width, mutation_scale=11, shrinkA=0, shrinkB=0)
    (x1, y1), (x0, y0) = pts[-1], pts[-2]
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=arrow, zorder=4)
    if both:
        (x1, y1), (x0, y0) = pts[0], pts[1]
        ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=arrow, zorder=4)


def badge(ax, label, x, y, kind):
    if kind == "N":
        ax.add_patch(Circle((x, y), 1.9, fc=N_COL, ec="white", lw=1.2, zorder=8))
    elif kind == "H":
        ax.add_patch(Rectangle((x - 1.7, y - 1.7), 3.4, 3.4, fc=H_COL, ec="white", lw=1.2, zorder=8))
    else:
        ax.add_patch(FancyBboxPatch((x - 2.1, y - 1.6), 4.2, 3.2, boxstyle="round,pad=0.0,rounding_size=0.8",
                                    fc=B_COL, ec="white", lw=1.2, zorder=8))
    ax.text(x, y, label, color="white", fontsize=6.2, fontweight="bold", ha="center", va="center", zorder=9)


def fig_topology():
    fig = plt.figure(figsize=(12.5, 8.0), dpi=220)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 150)
    ax.set_ylim(0, 96)
    ax.axis("off")

    ax.add_patch(Ellipse((72, 90.5), 34, 9, fc=C["internet"][0], ec=C["internet"][1], lw=1.6, zorder=2))
    ax.text(72, 90.5, "INTERNET\nCustomers, remote users, threat actors", ha="center", va="center",
            fontsize=8, fontweight="bold", color="#1a237e", zorder=3)

    for (_id, kind, x0, y0, x1, y1, label, fs, bold, dashed) in ELEMENTS:
        fc, ec = C[kind]
        ax.add_patch(FancyBboxPatch((x0, y0), x1 - x0, y1 - y0, boxstyle="round,pad=0,rounding_size=1.0",
                                    fc=fc, ec=ec, lw=1.5, ls="--" if dashed else "-", zorder=1 if dashed else 2))
        if label:
            ax.text((x0 + x1) / 2, (y0 + y1) / 2, label, ha="center", va="center", fontsize=fs,
                    fontweight="bold" if bold else "normal", color="#212121", zorder=5, linespacing=1.25)
    for (x, y, t, col) in ZONE_LABELS:
        ax.text(x, y, t, fontsize=7.6, fontweight="bold", color=col, ha="left", va="center", zorder=5)

    for e in EDGES:
        draw_edge(ax, *e)
    ax.text(82.5, 72.6, "IPsec VPN (IKEv2, AES-256-GCM)", ha="center",
            fontsize=7, fontweight="bold", color="#bf360c", zorder=6)
    ax.text(51.5, 87.0, "", fontsize=7)
    ax.text(103, 91.7, "HTTPS to cloud edge (WAF)", fontsize=7, color="#37474f", ha="center", zorder=6)

    for b, x, y in BOUNDARIES:
        badge(ax, b, x, y, "B")
    for n, x, y in SENSORS_N:
        badge(ax, n, x, y, "N")
    for h, x, y in SENSORS_H:
        badge(ax, h, x, y, "H")

    # legend
    ax.add_patch(Rectangle((2, 0.6), 146, 5, fc="#f5f5f5", ec="#b0bec5", lw=0.8, zorder=1))
    lx, ly = 5, 3.1
    badge(ax, "N", lx, ly, "N")
    ax.text(lx + 2.8, ly, "Network IDS/IPS sensor (N1-N5)", fontsize=7.4, va="center")
    badge(ax, "H", lx + 40, ly, "H")
    ax.text(lx + 42.8, ly, "Host IDS / EDR agent (H1-H4)", fontsize=7.4, va="center")
    badge(ax, "B", lx + 78, ly, "B")
    ax.text(lx + 81, ly, "Trust boundary with its own rule set (B1-B6)", fontsize=7.4, va="center")
    ax.plot([lx + 117, lx + 124], [ly, ly], color="#e65100", lw=3.4)
    ax.text(lx + 125.5, ly, "Encrypted tunnel", fontsize=7.4, va="center")

    fig.savefig(f"{OUT}/fig1_topology.png", dpi=220)
    plt.close(fig)


def export_drawio():
    S = 8  # px per unit
    H = 96

    def geo(x0, y0, x1, y1):
        return f'x="{x0 * S:.0f}" y="{(H - y1) * S:.0f}" width="{(x1 - x0) * S:.0f}" height="{(y1 - y0) * S:.0f}"'

    cells, cid = [], 2
    style_for = {
        "onprem": "rounded=1;dashed=1;fillColor=#fafafa;strokeColor=#455a64;verticalAlign=top;align=left;",
        "cloud": "rounded=1;dashed=1;fillColor=#e1f5fe;strokeColor=#0277bd;verticalAlign=top;align=left;",
        "fw": "rounded=1;fillColor=#ffe0b2;strokeColor=#e65100;fontStyle=1;",
        "dmz": "rounded=1;dashed=1;fillColor=#fff8e1;strokeColor=#ef6c00;verticalAlign=top;align=left;",
        "dmzbox": "rounded=1;fillColor=#ffffff;strokeColor=#ef6c00;",
        "user": "rounded=1;dashed=1;fillColor=#e3f2fd;strokeColor=#1565c0;verticalAlign=top;align=left;",
        "server": "rounded=1;dashed=1;fillColor=#e8f5e9;strokeColor=#2e7d32;verticalAlign=top;align=left;",
        "mgmt": "rounded=1;dashed=1;fillColor=#f3e5f5;strokeColor=#6a1b9a;verticalAlign=top;align=left;",
        "vgw": "rounded=1;fillColor=#ffe0b2;strokeColor=#e65100;fontStyle=1;",
        "cloudbox": "rounded=1;fillColor=#ffffff;strokeColor=#0277bd;",
        "inner": "rounded=1;fillColor=#ffffff;strokeColor=#607d8b;",
    }
    zone_title = {
        "onprem": "ON-PREMISES ENTERPRISE 10.10.0.0/16", "cloud": "AWS CLOUD - VPC 10.20.0.0/16",
        "dmz": "DMZ 10.10.10.0/24", "user": "USER LAN 10.10.20.0/24", "server": "SERVER VLAN 10.10.30.0/24",
        "mgmt": "MGMT / SOC 10.10.99.0/24", "public": "Public subnet 10.20.1.0/24",
        "app": "Private app subnet 10.20.2.0/24", "data": "Private data subnet 10.20.3.0/24",
        "sec": "Security subnet 10.20.99.0/24",
    }

    def cell(value, style, g, vertex=True):
        nonlocal cid
        cells.append(f'<mxCell id="{cid}" value="{escape(value)}" style="{style}html=1;whiteSpace=wrap;fontSize=11;" '
                     f'vertex="1" parent="1"><mxGeometry {g} as="geometry"/></mxCell>')
        cid += 1

    cell("INTERNET - customers, remote users, threat actors",
         "ellipse;fillColor=#e8eaf6;strokeColor=#3949ab;fontStyle=1;", geo(55, 86, 89, 95))
    for (eid, kind, x0, y0, x1, y1, label, fs, bold, dashed) in ELEMENTS:
        value = zone_title.get(eid, label.replace("\n", "<br>"))
        base = style_for[kind]
        cell(value if eid not in zone_title else escape(zone_title[eid]),
             base if eid != "public" and eid != "app" and eid != "data" and eid != "sec" else style_for["cloud"],
             geo(x0, y0, x1, y1))
    for (eid, kind, x0, y0, x1, y1, label, fs, bold, dashed) in ELEMENTS:
        pass
    for (pts, both, colour, width, dashed) in EDGES:
        (sx, sy), (tx, ty) = pts[0], pts[-1]
        mid = "".join(f'<mxPoint x="{x * S:.0f}" y="{(H - y) * S:.0f}"/>' for x, y in pts[1:-1])
        arrows = "startArrow=classic;" if both else "startArrow=none;"
        cells.append(
            f'<mxCell id="{cid}" style="endArrow=classic;{arrows}html=1;strokeColor={colour};strokeWidth={width};" '
            f'edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
            f'<mxPoint x="{sx * S:.0f}" y="{(H - sy) * S:.0f}" as="sourcePoint"/>'
            f'<mxPoint x="{tx * S:.0f}" y="{(H - ty) * S:.0f}" as="targetPoint"/>'
            f'<Array as="points">{mid}</Array></mxGeometry></mxCell>')
        cid += 1
    for b, x, y in BOUNDARIES:
        cell(b, "rounded=1;fillColor=#c62828;strokeColor=#ffffff;fontColor=#ffffff;fontStyle=1;", geo(x - 2.5, y - 1.8, x + 2.5, y + 1.8))
    for n, x, y in SENSORS_N:
        cell(n, "ellipse;fillColor=#6a1b9a;strokeColor=#ffffff;fontColor=#ffffff;fontStyle=1;fontSize=9;", geo(x - 2, y - 2, x + 2, y + 2))
    for h, x, y in SENSORS_H:
        cell(h, "rounded=0;fillColor=#2e7d32;strokeColor=#ffffff;fontColor=#ffffff;fontStyle=1;fontSize=9;", geo(x - 1.8, y - 1.8, x + 1.8, y + 1.8))
    xml = ('<mxfile host="app.diagrams.net"><diagram name="Hybrid cloud topology" id="hybrid1">'
           '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" page="1" pageScale="1" pageWidth="1250" '
           'pageHeight="800"><root><mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(cells) +
           "</root></mxGraphModel></diagram></mxfile>")
    with open(f"{OUT}/hybrid_cloud_topology.drawio", "w", encoding="utf-8") as fh:
        fh.write(xml)


# ================================================================ FIGURE 2
def fig_layers():
    layers = [
        ("7  Monitoring & response", "SIEM correlation, SOAR playbooks, 24x7 SOC, threat intelligence", "#4527a0"),
        ("6  Identity & access", "MFA everywhere, PAM / jump host, least-privilege IAM, SSO + conditional access", "#5e35b1"),
        ("5  Data", "TLS 1.2+/AES-256, KMS keys, DLP, immutable backups (Object Lock)", "#1565c0"),
        ("4  Application", "WAF (on-prem + AWS), secure SDLC, API gateway, input validation", "#0277bd"),
        ("3  Endpoint & host", "EDR / NGAV, HIDS (Wazuh), hardening (CIS), application allow-listing", "#00838f"),
        ("2  Network", "Segmentation, stateful + app-layer firewalls, NIDS / NIPS, IPsec VPN", "#2e7d32"),
        ("1  Perimeter", "NGFW, DDoS protection, reverse proxy, mail gateway, DNS filtering", "#ef6c00"),
    ]
    fig, ax = plt.subplots(figsize=(9, 5.6), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 8 * len(layers) / 1.0)
    ax.axis("off")
    h = 7.2
    for i, (name, desc, col) in enumerate(layers):
        y = (len(layers) - 1 - i) * 8 + 0.8
        ax.add_patch(FancyBboxPatch((1, y), 28, h, boxstyle="round,pad=0,rounding_size=1", fc=col, ec="none"))
        ax.add_patch(FancyBboxPatch((30, y), 69, h, boxstyle="round,pad=0,rounding_size=1", fc="#f5f5f5", ec=col, lw=1.4))
        ax.text(3, y + h / 2, name, color="white", fontsize=10, fontweight="bold", va="center")
        ax.text(32, y + h / 2, desc, fontsize=8.8, va="center", color="#212121")
    fig.savefig(f"{OUT}/fig2_layers.png", dpi=220, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


# ================================================================ FIGURE 3
def fig_malware():
    fig, ax = plt.subplots(figsize=(10, 4.4), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 44)
    ax.axis("off")
    boxes = [
        (1, "1. Ingress", "Email, web download,\nUSB, cloud upload", "#e8eaf6", "#3949ab"),
        (21, "2. Gateway filters", "SPF/DKIM/DMARC,\nAV + reputation,\nURL rewrite", "#fff3e0", "#ef6c00"),
        (41, "3. Sandbox", "Hold attachment,\ndetonate in VM,\nbehaviour verdict", "#f3e5f5", "#6a1b9a"),
        (61, "4. Endpoint", "EDR / NGAV, ASR rules,\nallow-listing,\nHIDS", "#e0f2f1", "#00695c"),
        (81, "5. SOC", "SIEM correlation,\nSOAR isolate + block", "#e3f2fd", "#1565c0"),
    ]
    for x, title, body, fc, ec in boxes:
        ax.add_patch(FancyBboxPatch((x, 18), 18, 20, boxstyle="round,pad=0,rounding_size=1.2", fc=fc, ec=ec, lw=1.6))
        ax.text(x + 9, 35, title, ha="center", va="center", fontsize=9.2, fontweight="bold", color=ec)
        ax.text(x + 9, 27, body, ha="center", va="center", fontsize=7.8, linespacing=1.3)
    for x in (19, 39, 59, 79):
        ax.annotate("", xy=(x + 2, 28), xytext=(x, 28),
                    arrowprops=dict(arrowstyle="-|>", color="#37474f", lw=1.6, mutation_scale=12))
    ax.text(50, 13.8, "Verdict: clean -> deliver   |   suspicious -> quarantine   |   malicious -> block + alert",
            ha="center", fontsize=8.4, color="#212121", fontweight="bold")
    ax.add_patch(FancyBboxPatch((1, 2), 98, 8, boxstyle="round,pad=0,rounding_size=1.2", fc="#fffde7", ec="#f9a825", lw=1.4))
    ax.text(50, 6, "Feedback loop: hashes, domains and IPs from the sandbox and EDR are pushed within minutes to the "
                   "firewalls, web proxy, DNS filter and email gateway",
            ha="center", va="center", fontsize=7.8, color="#5d4037")
    ax.annotate("", xy=(90, 10), xytext=(90, 18), arrowprops=dict(arrowstyle="-|>", color="#f9a825", lw=1.6, mutation_scale=12))
    fig.savefig(f"{OUT}/fig3_malware_flow.png", dpi=220, bbox_inches="tight", pad_inches=0.05)
    plt.close(fig)


# ================================================================ FIGURE 4
def fig_heatmap():
    # inherent risk: id -> (likelihood, impact)
    risks = {"T1": (4, 5), "T2": (4, 4), "T3": (3, 5), "T4": (3, 5), "T5": (4, 4), "T6": (3, 4),
             "T7": (3, 3), "T8": (4, 3), "T9": (2, 5), "T10": (2, 4)}
    fig, ax = plt.subplots(figsize=(6.4, 5.2), dpi=220)
    for l in range(1, 6):
        for i in range(1, 6):
            s = l * i
            col = "#66bb6a" if s <= 5 else "#fdd835" if s <= 11 else "#fb8c00" if s <= 19 else "#e53935"
            ax.add_patch(Rectangle((l - 0.5, i - 0.5), 1, 1, fc=col, ec="white", lw=2, alpha=0.9))
            ax.text(l + 0.38, i - 0.38, str(s), fontsize=7, ha="right", va="bottom", color="#263238", alpha=0.7)
    cells = {}
    for k, v in risks.items():
        cells.setdefault(v, []).append(k)
    for (l, i), ids in cells.items():
        txt = "\n".join(", ".join(ids[j:j + 2]) for j in range(0, len(ids), 2))
        ax.text(l, i, txt, ha="center", va="center", fontsize=9.5, fontweight="bold", color="#102027")
    ax.set_xlim(0.5, 5.5)
    ax.set_ylim(0.5, 5.5)
    ax.set_xticks(range(1, 6))
    ax.set_yticks(range(1, 6))
    ax.set_xticklabels(["1\nRare", "2\nUnlikely", "3\nPossible", "4\nLikely", "5\nAlmost\ncertain"], fontsize=8)
    ax.set_yticklabels(["1 Minor", "2 Moderate", "3 Significant", "4 Major", "5 Severe"], fontsize=8)
    ax.set_xlabel("Likelihood", fontsize=9.5, fontweight="bold")
    ax.set_ylabel("Impact", fontsize=9.5, fontweight="bold")
    ax.set_title("Inherent risk before blueprint controls", fontsize=10.5, fontweight="bold")
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    import matplotlib.patches as mp
    ax.legend(handles=[mp.Patch(fc="#66bb6a", label="Low (1-5)"), mp.Patch(fc="#fdd835", label="Medium (6-11)"),
                       mp.Patch(fc="#fb8c00", label="High (12-19)"), mp.Patch(fc="#e53935", label="Critical (20-25)")],
              loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=4, fontsize=7.6, frameon=False)
    fig.savefig(f"{OUT}/fig4_heatmap.png", dpi=220, bbox_inches="tight", pad_inches=0.08)
    plt.close(fig)


if __name__ == "__main__":
    fig_topology()
    export_drawio()
    fig_layers()
    fig_malware()
    fig_heatmap()
    print("figures done")
