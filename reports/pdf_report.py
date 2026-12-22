"""
PDF security assessment report (reportlab).

Pulls the current state from Supabase (machines, open findings, services, TLS
certificates) and writes: a summary with the grade, the machines, the 30
highest risks, default logins and certificate problems, a MITRE ATT&CK mapping
and, at the end, every open finding. One row per machine + CVE (or tool
check), with every port it was seen on. FYP-1 build: no fix sections.

  python -m reports.pdf_report          # writes reports/out/mini-soar-report.pdf
"""
from __future__ import annotations

from pathlib import Path
from datetime import datetime, timezone

from common.db import get_service_client
from .mitre_mapping import map_all

OUT_DIR = Path("./reports/out")


def _grade(score: float) -> str:
    return "F" if score >= 80 else "D" if score >= 60 else "C" if score >= 40 else "B" if score >= 20 else "A"


def _gather() -> dict:
    """Current state from Supabase. Only OPEN findings and OPEN ports count."""
    client = get_service_client()
    if not client:
        return {"assets": [], "vulns": [], "services": [], "all_services": [], "tls": []}
    from common.db import fetch_all
    services = fetch_all(client, "services")
    vulns = fetch_all(client, "vulnerabilities", eq={"status": "open"})
    vulns.sort(key=lambda v: float(v.get("ml_risk_score") or 0), reverse=True)
    return {
        "assets": fetch_all(client, "assets"),
        "vulns": vulns,
        "services": [s for s in services if (s.get("state") or "open") == "open"],
        "all_services": services,
        "tls": _safe_fetch(client, "tls_certs"),
    }


def _safe_fetch(client, table: str) -> list[dict]:
    from common.db import fetch_all
    try:
        return fetch_all(client, table)
    except Exception:
        return []


def _hosts_for_mitre(data: dict) -> list[dict]:
    """Rebuild each host (open services + open findings) for the ATT&CK mapping."""
    by_asset = {a["id"]: {"ip": a["ip"], "is_rogue": a.get("is_rogue"),
                          "services": [], "vulnerabilities": []} for a in data["assets"]}
    for s in data.get("services", []):
        h = by_asset.get(s["asset_id"])
        if h:
            h["services"].append({"service_name": s.get("service_name"),
                                  "has_default_cred": s.get("has_default_cred")})
    for v in data["vulns"]:
        h = by_asset.get(v["asset_id"])
        if h:
            h["vulnerabilities"].append({"in_kev": v.get("in_kev"),
                                         "finding_key": v.get("finding_key"),
                                         "source": v.get("source")})
    return list(by_asset.values())


def finding_key(v: dict, services: dict | None = None) -> tuple:
    """Same machine + same software + same CVE (or tool check) = the same problem,
    whichever port it was seen on (Samba on 139 and 445). The same CVE in two
    different programs (OpenSSH on 22 and ProFTPD on 2121) is two problems."""
    svc = (services or {}).get(v.get("service_id")) or {}
    product = (svc.get("product") or "").strip().lower()
    if v.get("cve_id"):
        return (v.get("asset_id"), "cve", v["cve_id"], product)
    return (v.get("asset_id"), v.get("source") or "",
            v.get("finding_key") or v.get("title") or v.get("id"), product)


def group_findings(data: dict) -> list[dict]:
    """
    One row per (host, program, CVE / tool finding), with every port it was seen on.
    The same Samba CVE on 139 and 445 is one problem with one fix, so it is
    listed (and counted) once.
    """
    ip_of = {a["id"]: str(a.get("ip") or "-").split("/")[0] for a in data["assets"]}
    svcs = {s["id"]: s for s in data.get("all_services", data.get("services", []))}
    port_of = {i: s.get("port") for i, s in svcs.items()}
    groups: dict = {}
    for v in data["vulns"]:
        k = finding_key(v, svcs)
        g = groups.get(k)
        port = port_of.get(v.get("service_id")) or v.get("port")
        if g is None:
            g = groups[k] = {
                "name": v.get("cve_id") or v.get("title") or v.get("finding_key") or "-",
                "ip": ip_of.get(v.get("asset_id"), "-"), "ports": set(),
                "source": v.get("source") or "cve", "cvss": v.get("cvss_score"),
                "epss": v.get("epss_score") or 0, "kev": bool(v.get("in_kev")),
                "ml": float(v.get("ml_risk_score") or 0),
                "confirmed": v.get("confidence") != "version-unconfirmed",
                "impact": v.get("impact") or _impact(v),
            }
        if port:
            g["ports"].add(int(port))
        g["ml"] = max(g["ml"], float(v.get("ml_risk_score") or 0))
        g["confirmed"] = g["confirmed"] or v.get("confidence") != "version-unconfirmed"
    out = sorted(groups.values(), key=lambda g: (g["kev"], g["ml"]), reverse=True)
    for g in out:
        g["ports"] = sorted(g["ports"])
    return out


def _impact(v: dict) -> str:
    """The attacker line for a row saved before migration 008."""
    try:
        from intel.impact import impact
        return impact(v)
    except Exception:
        return ""


def build_latest_report() -> str:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                    TableStyle)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_path = OUT_DIR / "mini-soar-report.pdf"
    data = _gather()

    assets = data["assets"]
    net_score = (sum(a.get("risk_score") or 0 for a in assets) / len(assets)) if assets else 0
    grade = _grade(net_score)
    findings = group_findings(data)
    kev = [f for f in findings if f["kev"]]
    unconfirmed = [f for f in findings if not f["confirmed"]]
    ip_of = {a["id"]: str(a.get("ip") or "-").split("/")[0] for a in assets}

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Title"], textColor=colors.HexColor("#1d4ed8"))
    small = ParagraphStyle("small", parent=styles["Normal"], fontSize=8, leading=10)
    story = []

    def table(rows, widths, head="#1d4ed8"):
        t = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(head)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 6 * mm))

    story.append(Paragraph("Mini-SOAR: Security Assessment Report", h1))
    story.append(Paragraph(
        f"Made on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}. "
        f"Lab network, allowed addresses only.", styles["Normal"]))
    story.append(Spacer(1, 8 * mm))

    # ---- 1. summary ------------------------------------------------------------
    story.append(Paragraph("Executive summary", styles["Heading2"]))
    summary = [
        ["Average risk of all machines", f"{net_score:.0f} of 100, grade {grade}",
         "Machines", str(len(assets))],
        ["Unknown devices", str(sum(1 for a in assets if a.get("is_rogue"))),
         "Used in real attacks (CISA KEV)", str(len(kev))],
        ["Findings on the dashboard", str(len(data["vulns"])),
         "Findings in this report", str(len(findings))],
        ["Version confirmed", str(len(findings) - len(unconfirmed)),
         "Version unconfirmed", str(len(unconfirmed))],
    ]
    t = Table(summary, colWidths=[44 * mm, 34 * mm, 50 * mm, 24 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2ff")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#eef2ff")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Paragraph(
        "Security grade: A below 20, B below 40, C below 60, D below 80, F from 80. "
        "The dashboard lists a finding once for every port; this report counts the same "
        "problem on several ports of one machine once (e.g. Samba on 139 and 445), so its "
        "total is lower. "
        "\"Unconfirmed\" means the CVE applies to the product but nmap could not pin the exact "
        "version: check the host before acting on it.", small))
    story.append(Spacer(1, 6 * mm))

    # ---- 2. assets ---------------------------------------------------------------
    story.append(Paragraph("Machines", styles["Heading2"]))
    arows = [["IP address", "Operating system", "Grade", "Risk", "Unknown"]]
    for a in sorted(assets, key=lambda x: x.get("risk_score") or 0, reverse=True)[:40]:
        arows.append([str(a.get("ip") or "-"), (a.get("os_guess") or "-")[:38],
                      a.get("risk_grade") or "-", f"{a.get('risk_score') or 0:.0f}",
                      "YES" if a.get("is_rogue") else "-"])
    if len(arows) == 1:
        arows.append(["(no assets yet)", "", "", "", ""])
    table(arows, [32, 62, 16, 16, 16], "#0f766e")

    # ---- 3. findings ---------------------------------------------------------------
    story.append(Paragraph("Fix these first", styles["Heading2"]))
    by_source: dict = {}
    for f in findings:
        by_source[f["source"]] = by_source.get(f["source"], 0) + 1
    tool_name = {"cve": "Nmap + CVE match", "nuclei": "Nuclei", "netexec": "NetExec"}
    story.append(Paragraph(
        "Open findings by tool: " + ", ".join(
            f"{tool_name.get(k, k)} {n}" for k, n in sorted(by_source.items()))
        if by_source else "No open findings.", styles["Normal"]))
    rows = [["Finding", "What an attacker can do", "Machine", "Ports", "Version", "KEV", "EPSS",
             "Risk"]]
    for f in findings[:30]:
        rows.append([
            Paragraph(str(f["name"])[:60], small), Paragraph(f["impact"] or "-", small), f["ip"],
            Paragraph(", ".join(map(str, f["ports"])) or "-", small),
            "confirmed" if f["confirmed"] else "unconfirmed",
            "YES" if f["kev"] else "-", f"{f['epss'] * 100:.1f}%", f"{f['ml']:.1f}",
        ])
    if len(rows) == 1:
        rows.append(["(no findings yet)"] + [""] * 7)
    story.append(Paragraph(
        f"The first {min(30, len(findings))} findings: those used in real attacks first, then the "
        f"highest risk. Every open finding is listed at the end.", small))
    table(rows, [30, 52, 24, 14, 18, 9, 12, 11])

    # ---- 4. default credentials + certificates --------------------------------------
    story.append(Paragraph("Default credentials and TLS certificates", styles["Heading2"]))
    crows = [["Host", "Port", "Service", "Problem"]]
    for s in data.get("services", []):
        if s.get("has_default_cred"):
            crows.append([ip_of.get(s.get("asset_id"), "-"), str(s.get("port")),
                          s.get("service_name") or "-", "default / weak password accepted"])
    for c in data.get("tls", []):
        probs = [p for p, on in (("expired", c.get("is_expired")),
                                 ("self-signed", c.get("is_self_signed")),
                                 (f"weak signature {c.get('weak_sig_alg')}", c.get("weak_sig_alg")),
                                 (f"old protocol {c.get('tls_version')}",
                                  (c.get("tls_version") or "") in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")))
                 if on]
        if probs:
            crows.append([ip_of.get(c.get("asset_id"), "-"), str(c.get("port")), "TLS",
                          Paragraph(", ".join(probs)[:200], small)])
    if len(crows) == 1:
        crows.append(["-", "-", "-", "none found"])
    table(crows, [30, 14, 26, 90], "#b45309")

    # ---- 7. MITRE ATT&CK ------------------------------------------------------------------
    story.append(Paragraph("MITRE ATT&amp;CK coverage", styles["Heading2"]))
    mitre = map_all(_hosts_for_mitre(data))
    mrows = [["Technique", "Name", "Tactic"]]
    for tech in mitre["coverage"]:
        mrows.append([tech["technique_id"], tech["name"], tech["tactic"]])
    if len(mrows) == 1:
        mrows.append(["-", "No techniques mapped yet", "-"])
    table(mrows, [25, 60, 55], "#7c3aed")
    # ---- 6. every open finding --------------------------------------------------------
    story.append(Paragraph(f"All open findings ({len(findings)})", styles["Heading2"]))
    arows = [["Finding", "What an attacker can do", "Machine", "Ports", "Found by", "Risk"]]
    tool_short = {"cve": "CVE match", "nuclei": "Nuclei", "netexec": "NetExec"}
    for f in findings:
        arows.append([Paragraph(str(f["name"])[:60], small), Paragraph(f["impact"] or "-", small),
                      f["ip"], Paragraph(", ".join(map(str, f["ports"])) or "-", small),
                      tool_short.get(f["source"], f["source"]), f"{f['ml']:.1f}"])
    if len(arows) == 1:
        arows.append(["(no findings yet)", "", "", "", "", ""])
    table(arows, [34, 70, 24, 16, 18, 12], "#475569")

    story.append(Paragraph(
        "This report was produced by the Mini-SOAR platform against an authorized "
        "lab environment. All scanning was restricted to the "
        "configured allowlist.", styles["Italic"]))

    SimpleDocTemplate(str(out_path), pagesize=A4,
                      title="Mini-SOAR Security Report").build(story)
    return str(out_path)


if __name__ == "__main__":
    print("Report written to:", build_latest_report())
