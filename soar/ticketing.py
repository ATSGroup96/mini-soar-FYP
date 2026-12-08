"""
Ticket creation + SLA timers + escalation + auto-suggested fixes.

After a scan:
  * open a ticket for each high-priority CVE (KEV, critical, ML risk >= 70,
    or on the team's CVE watchlist). Unconfirmed version matches get a ticket
    only when the CVE is on the watchlist or on CISA KEV (title tagged
    [unconfirmed]). The same CVE on two ports of one host (Samba on 139 and
    445) is ONE ticket that lists both ports
  * open a ticket for each default credential and each clear-text login service
  * attach an auto-suggested remediation playbook (soar/playbooks.py) to every
    ticket, so the analyst only confirms it
  * resolve tickets whose finding disappeared on the re-scan (verified fixed)
  * escalate tickets that are past their SLA
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from common.db import fetch_all, get_service_client
from common.audit import log_event
from common.notify import notify
from ml.features import WATCHLIST_REASON
from . import playbooks
from .remediation import os_family

# SLA windows (hours) by severity
SLA_HOURS = {"critical": 24, "high": 72, "medium": 168, "low": 336, "info": 720}
# a CVE with an ML risk score at or above this gets a ticket
PRIORITY_RISK = 70
# a Nuclei / NetExec finding of this severity gets a ticket (it was observed live)
TOOL_TICKET_SEVERITIES = ("critical", "high", "medium")


def needs_ticket(v: dict) -> bool:
    """The ticket rule for one finding (CVE match or tool finding)."""
    watched = WATCHLIST_REASON in (v.get("ml_reasons") or [])
    unconfirmed = v.get("confidence") == "version-unconfirmed"
    tool = (v.get("source") or "cve") != "cve"
    priority = (v.get("in_kev") or (v.get("severity") == "critical")
                or (v.get("ml_risk_score") or 0) >= PRIORITY_RISK or watched
                # a problem a tool SAW on the live service (not a version guess)
                or (tool and v.get("severity") in TOOL_TICKET_SEVERITIES))
    # an unconfirmed match ("this version MAY be affected") only gets a
    # ticket when the team watches this CVE or it is exploited in the wild (KEV)
    return bool(priority) and not (unconfirmed and not (watched or v.get("in_kev")))


def _sla_due(severity: str) -> str:
    hrs = SLA_HOURS.get(severity, 168)
    return (datetime.now(timezone.utc) + timedelta(hours=hrs)).isoformat()


def _insert_ticket(client, row: dict) -> bool:
    try:
        client.table("tickets").insert(row).execute()
        return True
    except Exception:
        # DB without the v2 suggested_action column
        row.pop("suggested_action", None)
        try:
            client.table("tickets").insert(row).execute()
            return True
        except Exception:
            return False


def _open_ticket_titles(client) -> set[str]:
    rows = (client.table("tickets").select("title,status")
            .neq("status", "resolved").neq("status", "rejected").execute().data)
    return {r["title"] for r in rows}


def open_tickets_for_scan(host_results: list[dict] | None = None) -> int:
    """Create tickets for new high-priority findings. Returns count created."""
    client = get_service_client()
    if not client:
        return 0

    services = {s["id"]: s for s in fetch_all(client, "services")}
    asset_rows = fetch_all(client, "assets", columns="id,ip,os_guess")
    asset_os = {a["id"]: os_family(a.get("os_guess")) for a in asset_rows}
    asset_ip = {a["id"]: a.get("ip") for a in asset_rows}
    vulns = fetch_all(client, "vulnerabilities", eq={"status": "open"})
    created = 0

    # ---- finding tickets (CVE matches, Nuclei templates, NetExec checks) ------
    # one ticket per (host, CVE / finding): the same flaw on two ports is one fix
    groups: dict[tuple, list[dict]] = {}
    for v in vulns:
        groups.setdefault(finding_key(v, services), []).append(v)
    ticketed = {t.get("vuln_id") for t in fetch_all(client, "tickets", columns="vuln_id")
                if t.get("vuln_id")}
    done_groups: set[tuple] = set()
    for v in vulns:
        key = finding_key(v, services)
        if key in done_groups:
            continue
        group = groups[key]
        if any(g["id"] in ticketed for g in group):
            done_groups.add(key)
            continue
        # the best-supported row of the group speaks for it
        v = sorted(group, key=lambda g: (g.get("confidence") != "version-confirmed",
                                         -(g.get("ml_risk_score") or 0)))[0]
        watched = WATCHLIST_REASON in (v.get("ml_reasons") or [])
        unconfirmed = v.get("confidence") == "version-unconfirmed"
        tool = (v.get("source") or "cve") != "cve"
        if not needs_ticket(v):
            continue
        done_groups.add(key)
        svc = services.get(v.get("service_id")) or {}
        sev = v.get("severity") or "medium"
        ip = asset_ip.get(v.get("asset_id"))
        places = []
        for g in sorted(group, key=lambda g: (services.get(g.get("service_id")) or {}).get("port") or 0):
            s = services.get(g.get("service_id")) or {}
            label = f"{s.get('service_name') or 'service'}" + (f":{s['port']}" if s.get("port") else "")
            if label not in places:
                places.append(label)
        on = ", ".join(places) or "service"
        name = v.get("cve_id") or v.get("title") or v.get("finding_key") or "finding"
        if tool and v.get("cve_id") and v.get("title"):
            name = f"{v['title']} ({v['cve_id']})"
        title = f"{name} on {on}" + \
                (" [KEV]" if v.get("in_kev") else "") + \
                (" [unconfirmed]" if unconfirmed else "") + (f" ({ip})" if ip else "")
        description = (v.get("description") or "")[:500]
        if tool:
            description = (f"Found by {v.get('source')} ({v.get('finding_key')}). "
                           + (f"Evidence: {v.get('evidence')}. " if v.get("evidence") else "")
                           + description)[:500]
        if unconfirmed:
            why = "On the CVE watchlist." if watched else \
                  "On CISA KEV (exploited in the wild)."
            description = (why + " The installed version could not be confirmed as "
                           "affected: check the version on the host before fixing. " + description)[:500]
        if _insert_ticket(client, {
            "vuln_id": v["id"], "asset_id": v["asset_id"], "title": title,
            "description": description,
            "severity": sev, "status": "open", "sla_due_at": _sla_due(sev),
            "suggested_action": playbooks.suggest(svc, cve=v, os=asset_os.get(v["asset_id"], "linux")),
        }):
            created += 1

    # ---- default-credential + clear-text service tickets ----------------------
    if host_results:
        titles = _open_ticket_titles(client)
        assets = {a["ip"]: a["id"] for a in
                  client.table("assets").select("id,ip").execute().data}
        for h in host_results:
            asset_id = assets.get(h["ip"])
            if not asset_id or not h.get("scan_ok", True):
                continue
            by_port = {s["port"]: s for s in h.get("services", [])}
            hos = os_family(h.get("os_guess"))
            for c in h.get("default_creds", []):
                title = f"Default credential '{c['username']}' on {c['service']}:{c['port']} ({h['ip']})"
                if title in titles:
                    continue
                if _insert_ticket(client, {
                    "asset_id": asset_id, "title": title, "severity": "critical",
                    "description": "A well-known default password is still accepted.",
                    "status": "open", "sla_due_at": _sla_due("critical"),
                    "suggested_action": playbooks.suggest(
                        by_port.get(c["port"]), default_cred_user=c["username"], os=hos),
                }):
                    created += 1
                    titles.add(title)
            for s in h.get("services", []):
                if (s.get("service_name") or "").lower() not in playbooks.CLEARTEXT_SERVICES:
                    continue
                title = f"Clear-text service {s['service_name']}:{s['port']} ({h['ip']})"
                if title in titles:
                    continue
                if _insert_ticket(client, {
                    "asset_id": asset_id, "title": title, "severity": "high",
                    "description": "Remote-login service sends credentials unencrypted.",
                    "status": "open", "sla_due_at": _sla_due("high"),
                    "suggested_action": playbooks.suggest(s, os=hos),
                }):
                    created += 1
                    titles.add(title)
            # risky services reachable from the network (RDP, SMB, DBs, backdoors)
            for s in h.get("services", []):
                port = s.get("port")
                what = playbooks.BACKDOOR_PORTS.get(port) or playbooks.EXPOSED_ADMIN_PORTS.get(port)
                if not what:
                    continue
                title = f"Exposed {what} :{port} ({h['ip']})"
                if title in titles:
                    continue
                sev = "critical" if port in playbooks.BACKDOOR_PORTS else "high"
                if _insert_ticket(client, {
                    "asset_id": asset_id, "title": title, "severity": sev,
                    "description": f"{what} is reachable from the network on port {port}.",
                    "status": "open", "sla_due_at": _sla_due(sev),
                    "suggested_action": playbooks.suggest(s, os=hos),
                }):
                    created += 1
                    titles.add(title)

    if created:
        log_event("engine", "tickets.created", "", {"count": created})
    return created


_PORT_IP = re.compile(r":(\d+) \(([^)]+)\)$")


def resolve_by_rescan(host_results: list[dict] | None) -> int:
    """
    Close host-level tickets (exposed port / clear-text service / default
    credential) when the latest scan of that host no longer shows the problem.
    Only hosts whose port scan really finished in this scan are judged, so a
    partial, failed or timed-out scan never closes tickets.
    """
    client = get_service_client()
    if not client or not host_results:
        return 0
    judged = [h for h in host_results if h.get("scan_ok", True)]
    open_ports = {h["ip"]: {s["port"] for s in h.get("services", [])} for h in judged}
    cred_ports = {h["ip"]: {c["port"] for c in h.get("default_creds", [])} for h in judged}
    n = 0
    for t in (client.table("tickets").select("id,title,status,vuln_id")
              .neq("status", "resolved").neq("status", "rejected").execute().data):
        if t.get("vuln_id"):
            continue  # CVE tickets are handled by resolve_fixed()
        m = _PORT_IP.search(t.get("title") or "")
        if not m:
            continue
        port, ip = int(m.group(1)), m.group(2)
        if ip not in open_ports:
            continue
        gone = port not in open_ports[ip]
        if (t["title"].startswith("Default credential") and port not in cred_ports[ip]):
            gone = True
        if gone:
            client.table("tickets").update({"status": "resolved"}).eq("id", t["id"]).execute()
            n += 1
    if n:
        log_event("engine", "tickets.resolved_by_rescan", "", {"count": n, "kind": "host-level"})
    return n


def finding_key(v: dict, services: dict | None = None) -> tuple:
    """Same host + same software + same CVE (or tool finding) = the same problem,
    whichever port it was seen on (Samba on 139 and 445). The same CVE in two
    different programs (Terrapin in OpenSSH :22 and ProFTPD :2121) is two fixes."""
    svc = (services or {}).get(v.get("service_id")) or {}
    product = (svc.get("product") or "").strip().lower()
    if v.get("cve_id"):
        return (v.get("asset_id"), "cve", v["cve_id"], product)
    return (v.get("asset_id"), v.get("source") or "",
            v.get("finding_key") or v.get("title") or v.get("id"), product)


def resolve_fixed() -> int:
    """Close CVE tickets whose vulnerability no longer appears (re-scan verified).
    A ticket for a CVE seen on two ports closes only when BOTH are gone."""
    client = get_service_client()
    if not client:
        return 0
    rows = fetch_all(client, "vulnerabilities")
    fixed = {v["id"]: v for v in rows if v.get("status") == "remediated"}
    if not fixed:
        return 0
    services = {s["id"]: s for s in fetch_all(client, "services", columns="id,product")}
    still_open = {finding_key(v, services) for v in rows if v.get("status") == "open"}
    n = 0
    for t in (client.table("tickets").select("id,vuln_id,status")
              .neq("status", "resolved").neq("status", "rejected").execute().data):
        v = fixed.get(t.get("vuln_id"))
        if v and finding_key(v, services) not in still_open:
            client.table("tickets").update({"status": "resolved"}).eq("id", t["id"]).execute()
            n += 1
    if n:
        log_event("engine", "tickets.resolved_by_rescan", "", {"count": n})
    return n


def escalate_overdue() -> int:
    """Mark tickets past SLA as escalated + notify. Returns count escalated."""
    client = get_service_client()
    if not client:
        return 0
    now = datetime.now(timezone.utc).isoformat()
    overdue = (client.table("tickets").select("*")
               .lt("sla_due_at", now).eq("escalated", False)
               .neq("status", "resolved").neq("status", "rejected").execute().data)
    for t in overdue:
        client.table("tickets").update(
            {"escalated": True, "status": "escalated"}).eq("id", t["id"]).execute()
        notify(client, "high", "SLA breached",
               f"Ticket '{t['title']}' is past its SLA.", "/tickets")
    if overdue:
        log_event("engine", "tickets.escalated", "", {"count": len(overdue)})
    return len(overdue)


# ---- one-time clean-up after a scoring change --------------------------------
RECHECK_STATUSES = ("open", "escalated")      # nobody is working on these yet
RECHECK_NOTE = (" [Closed: no longer meets the ticket rule after the risk-score update "
                "(ML risk below {risk}, not KEV, not critical, not on the watchlist).]")


def recheck_priority(apply: bool = False) -> list[dict]:
    """Find CVE / tool-finding tickets whose finding no longer meets needs_ticket()
    (for example after the risk score changed). Dry run unless apply=True; with apply
    they are set to 'rejected' (not needed) with a note, never deleted. Only open or
    escalated tickets without any planned fix are touched; host tickets (default
    password, clear-text service, exposed port) are never touched."""
    client = get_service_client()
    if not client:
        return []
    services = {x["id"]: x for x in fetch_all(client, "services")}
    vulns = fetch_all(client, "vulnerabilities")
    by_id = {v["id"]: v for v in vulns}
    groups: dict[tuple, list[dict]] = {}
    for v in vulns:
        if v.get("status") == "open":
            groups.setdefault(finding_key(v, services), []).append(v)
    busy = {r.get("ticket_id") for r in fetch_all(client, "remediations", columns="ticket_id")}
    found = []
    for t in fetch_all(client, "tickets"):
        if t.get("status") not in RECHECK_STATUSES or not t.get("vuln_id") or t["id"] in busy:
            continue
        v = by_id.get(t["vuln_id"])
        if not v or v.get("status") != "open":
            continue                            # gone findings: resolve_fixed() handles them
        group = groups.get(finding_key(v, services), [v])
        if any(needs_ticket(g) for g in group):
            continue
        found.append({"id": t["id"], "title": t["title"], "status": t["status"],
                      "ml_risk_score": max(float(g.get("ml_risk_score") or 0) for g in group),
                      "description": t.get("description") or ""})
    if apply and found:
        note = RECHECK_NOTE.format(risk=PRIORITY_RISK)
        for t in found:
            client.table("tickets").update({
                "status": "rejected", "description": (t["description"] + note)[:1000],
            }).eq("id", t["id"]).execute()
        log_event("engine", "tickets.recheck", "", {
            "closed": len(found), "rule": f"needs_ticket (ML risk >= {PRIORITY_RISK}, KEV, "
                                          "critical, watchlist, tool finding)"})
    return found


if __name__ == "__main__":
    import sys
    if sys.argv[1:2] != ["recheck"]:
        print("usage: python -m soar.ticketing recheck [--apply]")
        sys.exit(2)
    do_apply = "--apply" in sys.argv[2:]
    rows = recheck_priority(apply=do_apply)
    for r in sorted(rows, key=lambda r: -r["ml_risk_score"]):
        print(f"  {r['ml_risk_score']:5.1f}  {r['status']:<9}  {r['title']}")
    print(f"{len(rows)} ticket(s) " + ("closed (status 'rejected', note added)." if do_apply
                                       else "would be closed. Nothing changed (dry run); "
                                            "add --apply to close them."))
