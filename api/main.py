"""
FastAPI gateway: the API the dashboard calls for actions.

Read paths (lists of assets, findings, etc.) go straight from the browser to
Supabase (with RLS). This gateway handles the ACTIONS that must run trusted
server-side Python: starting a scan and reporting its progress, approving a
device, marking alerts as read, audit-chain verification and the PDF report.

Run (compose does this):
  uvicorn api.main:app --host 0.0.0.0 --port 8000

Authentication: every endpoint except /health needs the dashboard login, sent
as "Authorization: Bearer <Supabase access token>". The caller's identity and
role come from that token (common/auth.py), never from the request body.
  viewer  : scan status, engine status, scope, alerts, audit check, report
  analyst : + run scans
  admin   : + approve (or un-approve) a device
"""
from __future__ import annotations

import threading

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from common import auth, scope_store
from common.audit import log_event, verify_chain
from common.config import get_settings
from common.db import get_service_client

app = FastAPI(title="Mini-SOAR Gateway", version="1.4")
# bearer tokens (not cookies) carry the login, so a foreign page cannot act for a user
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"], allow_credentials=False,
)


def _who(role: str):
    """Dependency: the signed-in caller's profile, with at least `role`."""
    def dep(authorization: str | None = Header(default=None)) -> dict:
        try:
            return auth.require(get_service_client(), authorization, role)
        except auth.AuthError as e:
            raise HTTPException(e.status, str(e))
    return dep


viewer, analyst, admin = _who("viewer"), _who("analyst"), _who("admin")


def _client():
    client = get_service_client()
    if not client:
        raise HTTPException(503, "Supabase not configured")
    return client


def _actor(prof: dict) -> str:
    return prof.get("email") or prof.get("id") or "user"


def _engine_status() -> dict:
    """What the scoring and CVE data rest on right now (shown on Settings)."""
    status: dict = {}
    try:
        from ml.risk_score import model_status
        status["model"] = model_status()
    except Exception as e:
        status["model"] = {"engine": "unavailable", "trained": False, "error": str(e)[:120]}
    try:
        from intel.cli import intel_status
        status["intel"] = intel_status()
    except Exception as e:
        status["intel"] = {"cves": 0, "kev": 0, "epss": 0, "error": str(e)[:120]}
    try:
        from scanner import nuclei_scan, netexec_check
        status["tools"] = {"nuclei": nuclei_scan.available(), "netexec": netexec_check.available()}
    except Exception:
        status["tools"] = {"nuclei": False, "netexec": False}
    return status


@app.get("/health")
def health():
    """Public, minimal: the launchers use it to see that the API is up.
    Scope, model, feed and tool details are behind the login (GET /status)."""
    sc = scope_store.effective_scope()
    return {"ok": True, "authorized": sc["authorized"],
            "cloud": get_service_client() is not None}


@app.get("/status")
def status(prof: dict = Depends(viewer)):
    """Engine status for signed-in users (Settings page, top bar)."""
    sc = scope_store.effective_scope()
    return {"ok": True, "authorized": sc["authorized"], "scope_source": sc["source"],
            "scope": [str(n) for n in sc["allowed_ranges"]],
            "cloud": get_service_client() is not None,
            "scan": _scan_snapshot(),
            **_engine_status()}


# ----- device authorization (Assets page) -------------------------------------
class AuthorizeReq(BaseModel):
    ip: str
    authorized: bool = True
    note: str = ""


@app.post("/assets/authorize")
def authorize_asset(req: AuthorizeReq, prof: dict = Depends(admin)):
    """Mark a device as known/approved (no longer rogue), or revoke that.
    The engine also revokes it by itself when the device's MAC address changes."""
    client = _client()
    ip = req.ip.strip()
    rows = client.table("assets").select("id,ip,mac,is_authorized").eq("ip", ip).execute().data
    if not rows:
        raise HTTPException(404, f"No scanned device with IP {ip}.")
    a = rows[0]
    client.table("assets").update({"is_authorized": req.authorized,
                                   "is_rogue": not req.authorized}).eq("id", a["id"]).execute()
    log_event(_actor(prof), "asset.authorize" if req.authorized else "asset.unauthorize", ip,
              {"mac": a.get("mac"), "was": bool(a.get("is_authorized")), "note": req.note[:200]})
    return {"ip": ip, "is_authorized": req.authorized, "is_rogue": not req.authorized}


# ----- network scope (Settings page) -----------------------------------------
@app.get("/scope")
def get_scope(prof: dict = Depends(viewer)):
    """Current scope + the networks the engine is connected to (suggestions)."""
    sc = scope_store.effective_scope(force=True)
    ifaces = scope_store.engine_interfaces()
    return {
        "source": sc["source"], "authorized": sc["authorized"], "note": sc["note"],
        "updated_at": sc["updated_at"],
        "allowed_ranges": [str(n) for n in sc["allowed_ranges"]],
        "deny_hosts": sc["deny_hosts"],
        "env_master_switch": get_settings().authorized_lab_only,
        "ceiling": [str(n) for n in scope_store.ceiling()],
        "max_prefix": scope_store.MIN_PREFIX,
        "detected": ifaces,
        "engine_ips": [i["ip"] for i in ifaces],
    }


# ----- scanning --------------------------------------------------------------
class ScanReq(BaseModel):
    targets: list[str] | None = None
    full_ports: bool = False
    wait: bool = False


# A scan of a /24 takes minutes, longer than a browser or proxy keeps a request
# open. POST /scan therefore starts the scan in a background thread and returns
# at once; the dashboard polls GET /scan/status. The engine's file lock still
# guarantees one scan at a time (also against a scan started from the CLI).
_scan_lock = threading.Lock()
_scan_job: dict = {"state": "idle"}


def _scan_snapshot() -> dict:
    with _scan_lock:
        return dict(_scan_job)


def _scan_worker(targets, full_ports, actor):
    from scanner import engine
    try:
        result = engine.run_scan(targets=targets, full_ports=full_ports)
        done = {"state": "done", "meta": result.get("meta"), "uplink": result.get("uplink")}
    except engine.ScanBusy as e:
        done = {"state": "failed", "error": str(e), "busy": True}
    except Exception as e:
        done = {"state": "failed", "error": str(e)[:500]}
        log_event(actor, "scan.failed", ",".join(targets or []) or "scope",
                  {"error": str(e)[:300]})
    done["finished_at"] = _now()
    with _scan_lock:
        _scan_job.update(done)


def _now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).isoformat()


@app.post("/scan", status_code=202)
def run_scan(req: ScanReq, prof: dict = Depends(analyst)):
    """Start a scan in the background. 409 while another scan runs,
    400 when the engine refuses (no authorization, target out of scope)."""
    from scanner import engine
    from common.config import assert_authorized_to_run
    try:
        assert_authorized_to_run()          # fail fast with a clear message
        if req.targets:
            from common.allowlist import filter_targets
            if not filter_targets(req.targets):
                raise ValueError("None of the targets is inside the authorized scope.")
    except Exception as e:
        raise HTTPException(400, str(e))
    with _scan_lock:
        if _scan_job.get("state") == "running" or engine.scan_running():
            raise HTTPException(409, "A scan is already running. Wait for it to finish.")
        _scan_job.clear()
        _scan_job.update({"state": "running", "started_at": _now(), "by": _actor(prof),
                          "targets": req.targets or [], "full_ports": req.full_ports})
    log_event(_actor(prof), "scan.request", ",".join(req.targets or []) or "scope",
              {"full_ports": req.full_ports})
    t = threading.Thread(target=_scan_worker, name="scan",
                         args=(req.targets, req.full_ports, _actor(prof)), daemon=True)
    t.start()
    if req.wait:                            # CLI / tests: block until finished
        t.join()
    return _scan_snapshot()


@app.get("/scan/status")
def scan_status(prof: dict = Depends(viewer)):
    """idle | running | done | failed, with the result summary when done, and
    "progress": the current step, the tool in use and what was found so far
    (also for a scan started from the command line)."""
    from scanner import progress
    snap = _scan_snapshot()
    if snap.get("state") != "running":
        from scanner import engine
        if engine.scan_running():           # e.g. started from the CLI
            snap = {"state": "running", "by": "cli"}
    snap["progress"] = progress.current()
    return snap


# ----- alerts ----------------------------------------------------------------
class AlertsReadReq(BaseModel):
    ids: list[str] = []
    all: bool = False          # every alert that is not read yet
    read: bool = True          # False = mark as new again


@app.post("/notifications/read")
def alerts_read(req: AlertsReadReq, prof: dict = Depends(viewer)):
    """Mark alerts as read (or as new again). Browsers may only read the
    notifications table, so this goes through the API (service key)."""
    if not req.all and not req.ids:
        raise HTTPException(400, "give 'ids' or 'all': true")
    q = _client().table("notifications").update({"read": req.read})
    q = q.eq("read", False) if req.all else q.in_("id", req.ids[:500])
    rows = q.execute().data or []
    log_event(_actor(prof), "alerts.read" if req.read else "alerts.unread", "",
              {"count": len(rows), "all": req.all})
    return {"updated": len(rows)}


# ----- audit + reports -------------------------------------------------------
@app.get("/audit/verify")
def audit_verify(prof: dict = Depends(viewer)):
    """Re-check the audit hash chain and the signatures of the stored scan bundles."""
    from scanner.uplink import verify_stored_bundles
    from common.audit import verify_against_cloud
    ok, n, msg = verify_chain()
    cloud = verify_against_cloud(get_service_client())
    if ok and not cloud["ok"]:
        ok = False
        msg = (f"{msg} But {cloud['missing_locally']} of the newest {cloud['checked']} entries "
               f"in the cloud copy are missing from the local log (entries removed, or a "
               f"second engine writes to the same Supabase project).")
    return {"ok": ok, "entries": n, "message": msg, "cloud": cloud,
            "bundles": verify_stored_bundles()}


@app.get("/report/latest.pdf")
def report_pdf(prof: dict = Depends(viewer)):
    from fastapi.responses import FileResponse
    from reports.pdf_report import build_latest_report
    path = build_latest_report()
    log_event(_actor(prof), "report.download", "", {})
    return FileResponse(path, media_type="application/pdf",
                        filename="mini-soar-report.pdf")
