"""
PDF security assessment report (reportlab).

Pulls the current state from Supabase (assets, vulns, tickets, remediations),
computes the security grade, lists prioritized findings (one row per host +
CVE, with every port), default credentials and certificate problems, the patch
prioritization ranking (ours vs the paper's baseline, prediction accuracy), the
remediation history, and a MITRE ATT&CK technique mapping. Falls back to whatever data is available offline.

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
        return {"assets": [], "vulns": [], "services": [], "all_services": [], "tls": [],
                "tickets": [], "remediations": []}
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
        "tickets": fetch_all(client, "tickets"),
        "remediations": fetch_all(client, "remediations"),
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


def group_findings(data: dict) -> list[dict]:
    """
    One row per (host, program, CVE / tool finding), with every port it was seen on.
    The same Samba CVE on 139 and 445 is one problem with one fix, so it is
    listed (and counted) once.
    """
    from soar.ticketing import finding_key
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
            }
        if port:
            g["ports"].add(int(port))
        g["ml"] = max(g["ml"], float(v.get("ml_risk_score") or 0))
        g["confirmed"] = g["confirmed"] or v.get("confidence") != "version-unconfirmed"
    out = sorted(groups.values(), key=lambda g: (g["kev"], g["ml"]), reverse=True)
    for g in out:
        g["ports"] = sorted(g["ports"])
    return out


def _prioritization() -> dict | None:
    """Patch prioritization overview (same numbers as the dashboard), or None."""
    client = get_service_client()
    if not client:
        return None
    try:
        from soar import prioritization_store
        return prioritization_store.overview(client)
    except Exception:
        return None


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

    story.append(Paragraph("Mini-SOAR — Security Assessment Report", h1))
    story.append(Paragraph(
        f"Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · "
        f"Lab environment · Authorized scope only", styles["Normal"]))
    story.append(Spacer(1, 8 * mm))

    # ---- 1. summary ------------------------------------------------------------
    story.append(Paragraph("Executive summary", styles["Heading2"]))
    summary = [
        ["Security grade", grade, "Avg risk", f"{net_score:.0f}/100"],
        ["Assets", str(len(assets)),
         "Rogue devices", str(sum(1 for a in assets if a.get("is_rogue")))],
        ["Open findings (distinct)", str(len(findings)),
         "On CISA KEV", str(len(kev))],
        ["Version confirmed", str(len(findings) - len(unconfirmed)),
         "Version unconfirmed", str(len(unconfirmed))],
        ["Open tickets",
         str(sum(1 for t in data["tickets"] if t.get("status") not in ("resolved", "rejected"))),
         "Remediations", str(len(data["remediations"]))],
    ]
    t = Table(summary, colWidths=[38 * mm, 30 * mm, 38 * mm, 30 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef2ff")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#eef2ff")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(t)
    story.append(Paragraph(
        "A finding seen on several ports of one host (e.g. Samba on 139 and 445) is counted once. "
        "\"Unconfirmed\" means the CVE applies to the product but nmap could not pin the exact "
        "version: check the host before acting on it.", small))
    story.append(Spacer(1, 6 * mm))

    # ---- 2. assets ---------------------------------------------------------------
    story.append(Paragraph("Assets", styles["Heading2"]))
    arows = [["IP address", "Operating system", "Grade", "Risk", "Rogue"]]
    for a in sorted(assets, key=lambda x: x.get("risk_score") or 0, reverse=True)[:40]:
        arows.append([str(a.get("ip") or "-"), (a.get("os_guess") or "-")[:38],
                      a.get("risk_grade") or "-", f"{a.get('risk_score') or 0:.0f}",
                      "YES" if a.get("is_rogue") else "-"])
    if len(arows) == 1:
        arows.append(["(no assets yet)", "", "", "", ""])
    table(arows, [32, 62, 16, 16, 16], "#0f766e")

    # ---- 3. findings ---------------------------------------------------------------
    story.append(Paragraph("Prioritized findings (KEV / EPSS / ML)", styles["Heading2"]))
    by_source: dict = {}
    for f in findings:
        by_source[f["source"]] = by_source.get(f["source"], 0) + 1
    tool_name = {"cve": "Nmap + CVE match", "nuclei": "Nuclei", "netexec": "NetExec"}
    story.append(Paragraph(
        "Open findings by tool: " + ", ".join(
            f"{tool_name.get(k, k)} {n}" for k, n in sorted(by_source.items()))
        if by_source else "No open findings.", styles["Normal"]))
    rows = [["Finding", "Host", "Ports", "Tool", "Version", "CVSS", "EPSS", "KEV", "ML"]]
    for f in findings[:30]:
        rows.append([
            str(f["name"])[:34], f["ip"], ", ".join(map(str, f["ports"])) or "-",
            f["source"], "confirmed" if f["confirmed"] else "unconfirmed",
            str(f["cvss"] or "-"), f"{f['epss'] * 100:.1f}%",
            "YES" if f["kev"] else "-", f"{f['ml']:.0f}",
        ])
    if len(rows) == 1:
        rows.append(["(no findings yet)"] + [""] * 8)
    table(rows, [42, 24, 16, 13, 17, 10, 12, 9, 9])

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

    # ---- 5. patch prioritization ------------------------------------------------------
    story.append(Paragraph("Patch prioritization (what to fix first)", styles["Heading2"]))
    pr = _prioritization()
    if pr and pr.get("ranking"):
        prow = [["#", "Fix", "Host", "Risk drop", "Removes"]]
        for r in pr["ranking"][:10]:
            rem = r.get("removes") or {}
            what = ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in rem.items() if n) or "-"
            prow.append([str(r.get("rank")), str(r.get("label"))[:48], str(r.get("ip")),
                         f"{r.get('drop', 0):.1f}", what[:40]])
        table(prow, [8, 62, 26, 18, 46], "#0f766e")
        cmp_ = pr.get("comparison") or {}
        ours, base = cmp_.get("ours") or {}, cmp_.get("baseline") or {}
        acc = pr.get("accuracy") or {}
        story.append(Paragraph(
            f"Our ranking puts {ours.get('dangerous_in_top_k', 0)} dangerous fixes in its top "
            f"{cmp_.get('k', 5)} (first at rank {ours.get('first_dangerous_rank') or '-'}); the "
            f"paper's baseline puts {base.get('dangerous_in_top_k', 0)} (first at rank "
            f"{base.get('first_dangerous_rank') or '-'}). {cmp_.get('note', '')}", small))
        story.append(Paragraph(
            "Fix Impact Preview accuracy: " + (
                f"{acc['matched']} of {acc['checked']} predictions matched the next scan "
                f"({acc['accuracy_pct']}%, mean error {acc['mean_error']} risk points)."
                if acc.get("checked") else "no fix has been checked by a re-scan yet."), small))
    else:
        story.append(Paragraph("No ranking available (no scan data in the cloud database).", small))
    story.append(Spacer(1, 6 * mm))

    # ---- 6. remediation history ------------------------------------------------------------
    story.append(Paragraph("Remediation history", styles["Heading2"]))
    rrows = [["When", "Action", "Target", "Status", "Verified"]]
    rems = sorted(data["remediations"], key=lambda r: r.get("created_at") or "", reverse=True)
    for r in rems[:15]:
        params = r.get("action_params") or {}
        what = r.get("action_type") or "-"
        detail = params.get("port") or params.get("service") or params.get("username") or ""
        rrows.append([(r.get("executed_at") or r.get("created_at") or "")[:16].replace("T", " "),
                      f"{what} {detail}".strip()[:30], str(params.get("target_ip") or "-"),
                      r.get("status") or "-",
                      {True: "yes", False: "no"}.get(r.get("verified_fixed"), "-")])
    if len(rrows) == 1:
        rrows.append(["-", "no remediation yet", "-", "-", "-"])
    table(rrows, [30, 50, 28, 28, 18], "#475569")

    # ---- 7. MITRE ATT&CK ------------------------------------------------------------------
    story.append(Paragraph("MITRE ATT&amp;CK coverage", styles["Heading2"]))
    mitre = map_all(_hosts_for_mitre(data))
    mrows = [["Technique", "Name", "Tactic"]]
    for tech in mitre["coverage"]:
        mrows.append([tech["technique_id"], tech["name"], tech["tactic"]])
    if len(mrows) == 1:
        mrows.append(["-", "No techniques mapped yet", "-"])
    table(mrows, [25, 60, 55], "#7c3aed")
    story.append(Paragraph(
        "This report was produced by the Mini-SOAR platform against an authorized "
        "lab environment. All scanning and remediation were restricted to the "
        "configured allowlist.", styles["Italic"]))

    SimpleDocTemplate(str(out_path), pagesize=A4,
                      title="Mini-SOAR Security Report").build(story)
    return str(out_path)


if __name__ == "__main__":
    print("Report written to:", build_latest_report())
