"""
Scan orchestration.

Pipeline per run:
  discover live hosts (scope-gated)
    -> for each host: port/service/OS scan
         -> default-credential check
         -> TLS certificate check
         -> (optional) offline CVE match        [intel, Part 3]
         -> (optional) ML explainable risk score [ml,    Part 4]
    -> encrypted + signed uplink to cloud / offline store

The intel and ML stages are imported lazily; if those modules are not present
yet the scan still completes with everything up to that point.
"""
from __future__ import annotations

import time

from common.config import assert_authorized_to_run, get_settings
from common.audit import log_event
from common import syslog_logger as slog

from . import discovery, port_scan, default_creds, tls_check, uplink, progress

# FYP-1 evaluation build: the scan does only milestones 1-5 (discovery, scanning,
# CVE matching, ML risk score). Ticketing / SLA (milestone 6) and the Fix Impact
# Preview check (milestone 7) are switched off here on purpose; the tests switch
# them on to keep that code checked. Set in code (not .env) so it cannot be
# turned on by accident.
LATER_MILESTONES = False


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _try_cve_match(host_result: dict) -> None:
    """Enrich services with CVE matches if the intel module is available."""
    try:
        from intel.match import match_host  # Part 3
    except Exception:
        return
    try:
        host_result["vulnerabilities"] = match_host(host_result)
    except Exception as e:
        log_event("engine", "cve.match.error", host_result["ip"],
                  {"error": str(e)[:200]})


def _try_ml_score(host_result: dict) -> None:
    """Attach explainable ML risk scores if the ML module is available."""
    try:
        from ml.risk_score import score_host  # Part 4
    except Exception:
        return
    try:
        score_host(host_result)
    except Exception as e:
        log_event("engine", "ml.score.error", host_result["ip"],
                  {"error": str(e)[:200]})


def _enabled(name: str) -> bool:
    """SCAN_NUCLEI / SCAN_NETEXEC in .env (default on); 'false' switches a tool off."""
    import os
    return (os.environ.get(name, "true") or "true").strip().lower() not in ("false", "0", "no", "off")


_TOOL_STEPS = (("SCAN_NUCLEI", "nuclei_scan", "settings", "Nuclei"),
               ("SCAN_NETEXEC", "netexec_check", "sharing", "NetExec"))
_SEVERITY_LEVEL = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


def _port_of(s) -> int | None:
    return s.get("port") if isinstance(s, dict) else getattr(s, "port", None)


def _tool_preview(mod: str, module, ip: str, services) -> str:
    """The command a tool step runs, as the dashboard shows it."""
    try:
        if mod == "nuclei_scan":
            n = len(module.build_targets(ip, services))
            return (f"nuclei -tags {module.RUN_TAGS} -severity info,{module.SEVERITIES} "
                    f"({n} target{'s' if n != 1 else ''} on {ip})")
        cmds = module.build_commands("nxc", ip, {p for p in map(_port_of, services) if p})
        return " ; ".join(" ".join(a if a else "''" for a in argv) for _, argv in cmds) \
            or "nxc (no file-sharing, RDP or WinRM port is open)"
    except Exception:
        return mod


def _try_tools(ip: str, services) -> list[dict]:
    """Nuclei template checks + NetExec read-only posture checks for one host.
    A missing tool or a tool error never stops the scan."""
    found: list[dict] = []
    for env, mod, key, label in _TOOL_STEPS:
        if not _enabled(env):
            progress.step(key, f"{label} is switched off")
            progress.event(f"{label} is switched off ({env}=false in .env), so this step "
                           f"was skipped", "medium")
            continue
        try:
            module = __import__(f"scanner.{mod}", fromlist=["check_host"])
            progress.step(key, _tool_preview(mod, module, ip, services))
            if hasattr(module, "available") and not module.available():
                progress.event(f"{label} is not installed, so this step was skipped. "
                               f"Run run.bat update to install it", "medium")
            res = module.check_host(ip, services)
            found += res
            progress.event(f"{label} finished with {len(res)} finding{'s' if len(res) != 1 else ''}")
            for f in res:
                where = f" on port {f['port']}" if f.get("port") else ""
                progress.event(f"{f.get('title') or f.get('finding_key')}{where}",
                               _SEVERITY_LEVEL.get(str(f.get("severity") or "").lower(), "info"))
        except Exception as e:
            log_event("engine", f"{mod}.error", ip, {"error": str(e)[:200]})
            progress.event(f"{label} stopped with an error: {str(e)[:150]}", "medium")
    return found


def _software(svc: dict) -> str:
    soft = " ".join(str(x) for x in (svc.get("product"), svc.get("version")) if x).strip()
    return soft or svc.get("service_name") or "unknown software"


def _report_ports(host_result: dict) -> None:
    """ "Found so far" lines after the port scan of one machine."""
    ip, services = host_result["ip"], host_result.get("services", [])
    if not host_result.get("scan_ok", True):
        progress.event(f"The port scan of {ip} did not finish. Nothing is closed for this "
                       f"machine; scan it again", "medium")
    n = len(services)
    os_guess = host_result.get("os_guess")
    progress.event(f"{ip} has {n} open port{'s' if n != 1 else ''}"
                   + (f". It runs {os_guess}" if os_guess else ""))
    for svc in sorted(services, key=lambda x: x.get("port") or 0):
        progress.event(f"Port {svc.get('port')} is open: {_software(svc)}")


def _report_findings(host_result: dict) -> None:
    """One "Found so far" line per port with findings: count and highest risk."""
    by_port: dict = {}
    for v in host_result.get("vulnerabilities", []):
        n, top = by_port.get(v.get("port"), (0, 0.0))
        by_port[v.get("port")] = (n + 1, max(top, float(v.get("ml_risk_score") or 0)))
    if not by_port:
        progress.event(f"No known weakness matched the software on {host_result['ip']}")
    for port in sorted(by_port, key=lambda p: (p is None, p or 0)):
        n, top = by_port[port]
        where = f"Port {port}" if port is not None else host_result["ip"]
        progress.event(f"{where}: {n} finding{'s' if n != 1 else ''}, highest risk {top:.1f}",
                       progress.level_for_risk(top))


def _report_totals(machines: int, hosts: list[dict]) -> None:
    vulns = [v for h in hosts for v in h.get("vulnerabilities", [])]
    progress.totals(machines=machines,
                    open_ports=sum(len(h.get("services", [])) for h in hosts),
                    findings=len(vulns), kev=sum(1 for v in vulns if v.get("in_kev")))


def _mark_rogue(host_result: dict) -> None:
    """Rogue = not on the authorized asset list. Set BEFORE scoring, because
    "rogue_asset" is one of the risk model's inputs (uplink sets it again)."""
    try:
        from common.db import get_service_client
        client = get_service_client()
        if not client:
            return
        rows = (client.table("assets").select("is_authorized")
                .eq("ip", host_result["ip"]).execute().data)
        host_result["is_rogue"] = not (rows and rows[0].get("is_authorized"))
    except Exception:
        pass


class ScanBusy(RuntimeError):
    """Another scan is already running (only one at a time)."""


def scan_running() -> bool:
    """True while some process holds the scan lock (API thread or CLI)."""
    from common.filelock import file_lock, LockBusy
    try:
        with file_lock("./data/.scan.lock", blocking=False):
            return False
    except LockBusy:
        return True


def run_scan(targets: list[str] | None = None, full_ports: bool = False) -> dict:
    """Run one full scan; refuses to start while another scan is running."""
    assert_authorized_to_run()  # fail closed before anything happens
    from common.filelock import file_lock, LockBusy
    try:
        with file_lock("./data/.scan.lock", blocking=False):
            try:
                return _run_scan(targets, full_ports)
            except BaseException as e:
                progress.event(f"The scan stopped: {str(e)[:200] or type(e).__name__}", "critical")
                progress.finish("failed", f"{type(e).__name__}: {e}")
                raise
    except LockBusy:
        raise ScanBusy("A scan is already running. Wait for it to finish.")


def _run_scan(targets: list[str] | None, full_ports: bool) -> dict:
    s = get_settings()
    started = time.time()
    from common.scope_store import effective_scope
    scope = (",".join(str(n) for n in effective_scope()["allowed_ranges"])
             if targets is None else ",".join(targets))

    log_event("engine", "scan.start", scope, {"full_ports": full_ports})
    slog.send(f"=== SCAN START scope={scope} ===", slog.NOTICE)
    progress.start(scope)
    progress.step("discover", f"ARP request (Scapy), then nmap -sn, to {scope}")
    progress.event(f"Asking every allowed address in {scope} to answer")

    live = discovery.discover(targets)
    if live:
        progress.event(f"{len(live)} machine{'s' if len(live) != 1 else ''} answered: "
                       + ", ".join(h.ip for h in live[:10]) + (" ..." if len(live) > 10 else ""))
    else:
        progress.event("No machine answered. Check that the lab machine is switched on "
                       "and inside the allowed network", "medium")
    progress.totals(machines=len(live))
    host_results: list[dict] = []
    # live results: each finished stage of a host is shown on the dashboard at
    # once (scanner/uplink.push_progress); the final upload below completes it
    live_ctx = {"scope": scope, "started_at": _iso(started)}

    try:
        for number, host in enumerate(live, start=1):
            progress.machine(host.ip, number, len(live))
            progress.step("ports", port_scan.command_preview(host.ip, full_ports))
            hs = port_scan.scan_host(host.ip, mac=host.mac, full_ports=full_ports)
            services = [vars(svc) for svc in hs.services]
            host_result = {
                "ip": hs.ip, "mac": hs.mac, "hostname": hs.hostname,
                "os_guess": hs.os_guess, "os_accuracy": hs.os_accuracy,
                "services": services, "tls": [], "default_creds": [],
                # False when nmap failed or timed out: "no open ports" then proves
                # nothing, and the upload / ticket steps leave this host untouched
                "scan_ok": hs.scan_ok,
            }

            _report_ports(host_result)
            _report_totals(len(live), host_results + [host_result])

            # stage 1: ports + versions -> CVE matches -> ML score (about 1-2 minutes)
            progress.step("match", "intel/match.py (offline CVE database), then ml/risk_score.py")
            _try_cve_match(host_result)   # Part 3 (optional)
            _mark_rogue(host_result)
            _try_ml_score(host_result)    # Part 4 (optional)
            _report_findings(host_result)
            _report_totals(len(live), host_results + [host_result])
            uplink.push_progress(live_ctx, host_result, "ports")
            progress.scan_row(live_ctx.get("scan_id"))

            # stage 2: default-credential hygiene check
            progress.step("logins", "scanner/default_creds.py (a short list of factory "
                                    "logins for SSH, FTP and web pages)")
            creds = default_creds.check_host(host.ip, hs.services)
            for c in creds:
                progress.event(f"{str(c.service).upper()} on port {c.port} accepts the login "
                               f"'{c.username}'", "high")
            if not creds:
                progress.event("No factory login was accepted")
            cred_ports = {c.port for c in creds}
            for svc in services:
                if svc["port"] in cred_ports:
                    svc["has_default_cred"] = True
            host_result["default_creds"] = [vars(c) for c in creds]
            if creds:
                _try_ml_score(host_result)
                uplink.push_progress(live_ctx, host_result, "default_creds")

            # stage 3: TLS certificates, Nuclei (misconfig / panels / default logins)
            # + NetExec (SMB / RDP / WinRM); written by the final upload
            progress.step("settings", "scanner/tls_check.py (certificates)")
            host_result["tls"] = [vars(c) for c in tls_check.check_host(host.ip, hs.services)]
            extra = _try_tools(host.ip, hs.services) if hs.scan_ok else []
            if extra:
                # one finding format: tool findings join the CVE matches
                from ml.finding_map import merge_into_host
                host_result["tool_findings"] = merge_into_host(host_result, extra)
                _try_ml_score(host_result)

            host_results.append(host_result)
            _report_totals(len(live), host_results)

        finished = time.time()
        scan_meta = {
            "scope": scope, "started_at": _iso(started),
            "finished_at": _iso(finished), "host_count": len(host_results),
            "status": "completed",
            "summary": {
                "live_hosts": len(host_results),
                "open_services": sum(len(h["services"]) for h in host_results),
                "default_cred_hits": sum(len(h["default_creds"]) for h in host_results),
                "tool_findings": sum(h.get("tool_findings", 0) for h in host_results),
                # hosts whose port scan failed or timed out (nothing is closed for them)
                "failed_hosts": sum(1 for h in host_results if not h.get("scan_ok", True)),
                "duration_sec": round(finished - started, 1),
            },
        }

        n_found = sum(len(h.get("vulnerabilities", [])) for h in host_results)
        progress.step("save", "scanner/uplink.py (to Supabase, and an encrypted copy on this PC)")
        progress.event(f"Saving {n_found} finding{'s' if n_found != 1 else ''}")
        result = uplink.push_scan(scan_meta, host_results, scan_id=live_ctx.get("scan_id"))
        progress.scan_row(result.get("scan_id") if isinstance(result, dict) else None)
    except BaseException as e:
        # a crash after live results were written: the scan row must not stay "running"
        uplink.mark_scan_failed(live_ctx, e)
        raise

    # milestones 6 + 7 (off in the FYP-1 build, see LATER_MILESTONES above)
    if LATER_MILESTONES:
        _later_milestones(scan_meta, host_results)

    # the scan row was written before the ticket step: store the final summary
    if result.get("scan_id"):
        try:
            from common.db import get_service_client
            get_service_client().table("scans").update(
                {"summary": scan_meta["summary"]}).eq("id", result["scan_id"]).execute()
        except Exception:
            pass

    log_event("engine", "scan.finish", scope, scan_meta["summary"])
    where = result.get("mode") if isinstance(result, dict) else None
    progress.event(f"Scan finished in {scan_meta['summary']['duration_sec']:.0f} seconds: "
                   f"{n_found} finding{'s' if n_found != 1 else ''} on {len(host_results)} "
                   f"machine{'s' if len(host_results) != 1 else ''}"
                   + (" (saved on this PC only: the online database was not reached)"
                      if where == "offline" else ""))
    progress.finish("done")
    slog.send(f"=== SCAN DONE {scan_meta['summary']} ===", slog.NOTICE)
    return {"meta": scan_meta, "uplink": result, "hosts": host_results}


def _later_milestones(scan_meta: dict, host_results: list) -> None:
    """Ticketing / SLA (milestone 6) and the Fix Impact Preview check (milestone 7)."""
    # open SLA-tracked tickets for high-priority findings + escalate overdue
    try:
        from soar.ticketing import (open_tickets_for_scan, escalate_overdue,
                                    resolve_fixed, resolve_by_rescan)
        resolved = resolve_fixed() + resolve_by_rescan(host_results)
        opened = open_tickets_for_scan(host_results)
        escalated = escalate_overdue()
        scan_meta["summary"]["tickets_opened"] = opened
        scan_meta["summary"]["tickets_resolved"] = resolved
        scan_meta["summary"]["tickets_escalated"] = escalated
    except Exception as e:
        log_event("engine", "ticketing.error", "", {"error": str(e)[:200]})

    # patch prioritization: compare each verified fix's Fix Impact Preview
    # with what this scan really found
    try:
        from soar.prioritization_store import evaluate_pending
        scan_meta["summary"]["fix_checks"] = evaluate_pending(host_results)
    except Exception as e:
        log_event("engine", "fix_preview.check.error", "", {"error": str(e)[:200]})
