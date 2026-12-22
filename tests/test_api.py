"""API gateway: every endpoint, through real HTTP requests (FastAPI TestClient)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
pyotp = pytest.importorskip("pyotp")

from fastapi.testclient import TestClient             # noqa: E402

from api import main                                   # noqa: E402
from scanner import engine, uplink                     # noqa: E402
from soar import remediation, ticketing, totp_2fa      # noqa: E402
from tests.conftest import META_IP, make_host, make_user  # noqa: E402


@pytest.fixture
def api():
    return TestClient(main.app)


@pytest.fixture
def admin(supa):
    return make_user(supa, "admin")


@pytest.fixture
def analyst(supa):
    return make_user(supa, "analyst", totp=False)


@pytest.fixture
def viewer(supa):
    return make_user(supa, "viewer", totp=False)


@pytest.fixture
def scanned(supa):
    from ml.risk_score import score_host
    h = score_host(make_host())
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    ticketing.open_tickets_for_scan([h])
    return h


def ticket(supa, start="Clear-text"):
    return next(t for t in supa.rows("tickets") if t["title"].startswith(start))


# ---- health / scope ----------------------------------------------------------
def test_health_offline(api):
    r = api.get("/health").json()
    assert r == {"ok": True, "cloud": False, "authorized": True}   # public: nothing more


def test_status_needs_login_and_has_engine_details(api, supa, viewer):
    assert api.get("/status").status_code == 401
    r = api.get("/status", headers=viewer["h"]).json()
    assert r["scope"] == ["192.168.56.0/24", "127.0.0.1/32"]
    assert r["model"]["engine"] == "epss-only" and r["model"]["trained"] is False
    assert r["intel"]["cves"] == 0 and r["push"]["configured"] is False
    assert r["intel"]["stale"] is True and set(r["intel"]["stale_feeds"]) == {"kev", "epss"}
    assert r["scan"]["state"] in ("idle", "done", "failed")


def test_health_reports_cloud(api, supa):
    assert api.get("/health").json()["cloud"] is True


def test_get_scope(api, viewer):
    r = api.get("/scope", headers=viewer["h"]).json()
    assert r["allowed_ranges"] == ["192.168.56.0/24", "127.0.0.1/32"]
    assert r["editable"] is False and r["env_master_switch"] is True and r["max_prefix"] == 22


def test_set_scope_needs_dashboard_mode(api, admin):
    r = api.post("/scope", headers=admin["h"], json={"totp_code": admin["code"](),
                                                     "allowed_ranges": ["192.168.110.0/24"]})
    assert r.status_code == 400 and "SCOPE_SOURCE=env" in r.text


def test_set_scope_admin_2fa_and_validation(api, supa, admin, set_env, audit_actions):
    set_env(SCOPE_SOURCE="dashboard")
    h = admin["h"]
    body = {"totp_code": "000000",
            "allowed_ranges": ["192.168.110.0/24"], "deny_hosts": ["192.168.110.1"],
            "authorized": True, "authorization_note": "Own VirtualBox lab"}
    if admin["code"]() != "000000":
        assert api.post("/scope", headers=h, json=body).status_code == 403   # wrong code
    body["totp_code"] = admin["code"]()
    assert api.post("/scope", headers=h, json=dict(body, allowed_ranges=["8.8.8.0/24"])).status_code == 400
    body["totp_code"] = admin["code"]()
    r = api.post("/scope", headers=h, json=body)
    assert r.status_code == 200 and r.json()["allowed_ranges"] == ["192.168.110.0/24"]
    assert {"scope.update", "scope.totp_fail"} & set(audit_actions())
    viewer = make_user(supa, "viewer", email="v@lab")
    assert api.post("/scope", headers=viewer["h"], json=body).status_code == 403
    assert api.post("/scope", headers={"Authorization": "Bearer t-nobody"},
                    json=body).status_code == 403                       # no profile
    assert api.post("/scope", json=body).status_code == 401              # not signed in


# ---- scan --------------------------------------------------------------------
def wait_scan(api, h, timeout=5.0):
    import time
    end = time.time() + timeout
    while time.time() < end:
        s = api.get("/scan/status", headers=h).json()
        if s["state"] != "running":
            return s
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


def test_scan_endpoint_runs_engine_in_background(api, analyst, monkeypatch):
    import threading
    seen, gate = {}, threading.Event()

    def fake(targets=None, full_ports=False):
        seen.update(targets=targets, full_ports=full_ports)
        gate.wait(5)
        return {"meta": {"host_count": 1}, "uplink": {"mode": "offline"}, "hosts": []}
    monkeypatch.setattr(engine, "run_scan", fake)
    r = api.post("/scan", headers=analyst["h"], json={"targets": [META_IP], "full_ports": True})
    assert r.status_code == 202 and r.json()["state"] == "running"      # returns at once
    assert api.get("/scan/status", headers=analyst["h"]).json()["state"] == "running"
    # a second scan while the first runs is refused
    assert api.post("/scan", headers=analyst["h"], json={}).status_code == 409
    gate.set()
    s = wait_scan(api, analyst["h"])
    assert s["state"] == "done" and s["meta"]["host_count"] == 1 and s["finished_at"]
    assert seen == {"targets": [META_IP], "full_ports": True}


def test_scan_wait_flag_blocks_until_done(api, analyst, monkeypatch):
    monkeypatch.setattr(engine, "run_scan", lambda **k: {"meta": {"host_count": 2}, "uplink": {}})
    r = api.post("/scan", headers=analyst["h"], json={"wait": True})
    assert r.status_code == 202 and r.json()["state"] == "done" and r.json()["meta"]["host_count"] == 2


def test_scan_busy_and_errors(api, analyst, monkeypatch, set_env):
    def busy(**k):
        raise engine.ScanBusy("A scan is already running.")
    monkeypatch.setattr(engine, "run_scan", busy)
    r = api.post("/scan", headers=analyst["h"], json={"wait": True}).json()
    assert r["state"] == "failed" and r["busy"] is True

    monkeypatch.setattr(engine, "scan_running", lambda: True)      # CLI scan holds the lock
    assert api.post("/scan", headers=analyst["h"], json={}).status_code == 409
    assert api.get("/scan/status", headers=analyst["h"]).json()["state"] == "running"
    monkeypatch.setattr(engine, "scan_running", lambda: False)

    def boom(**k):
        raise RuntimeError("nmap crashed")
    monkeypatch.setattr(engine, "run_scan", boom)
    r = api.post("/scan", headers=analyst["h"], json={"wait": True}).json()
    assert r["state"] == "failed" and "nmap crashed" in r["error"]

    # refused before any thread starts
    r = api.post("/scan", headers=analyst["h"], json={"targets": ["8.8.8.8"]})
    assert r.status_code == 400 and "authorized scope" in r.text
    set_env(AUTHORIZED_LAB_ONLY="false")
    r = api.post("/scan", headers=analyst["h"], json={})
    assert r.status_code == 400 and "Refusing to run" in r.text


def test_scan_needs_analyst_role(api, viewer, monkeypatch):
    monkeypatch.setattr(engine, "run_scan", lambda **k: pytest.fail("must not scan"))
    assert api.post("/scan", json={}).status_code == 401
    assert api.post("/scan", headers=viewer["h"], json={}).status_code == 403


# ---- remediation pipeline over HTTP ------------------------------------------
def test_full_remediation_flow(api, supa, scanned, admin, analyst, monkeypatch):
    ran = []
    monkeypatch.setattr(remediation, "run_remote",
                        lambda ip, cmds, check=True: ran.extend(cmds) or [(c, 0, "ok") for c in cmds])
    from soar import worker
    monkeypatch.setattr(worker, "verify_fix", lambda *a: True)
    t = ticket(supa)

    r = api.post("/remediation/request", headers=analyst["h"], json={
        "ticket_id": t["id"], "asset_ip": META_IP, "action_type": "stop_service",
        "params": {"service": "telnet", "port": 23}})
    assert r.status_code == 200 and "DRY-RUN" in r.json()["preview"] and ran == []
    rid = r.json()["remediation"]["id"]
    assert r.json()["remediation"]["requested_by"] == analyst["id"]     # from the login

    # an analyst can ask for a fix but never approve it
    assert api.post("/remediation/approve", headers=analyst["h"],
                    json={"remediation_id": rid, "totp_code": admin["code"]()}).status_code == 403
    bad = api.post("/remediation/approve", headers=admin["h"],
                   json={"remediation_id": rid, "totp_code": "12"})
    assert bad.status_code == 403 and ran == []

    ok = api.post("/remediation/approve", headers=admin["h"],
                  json={"remediation_id": rid, "totp_code": admin["code"]()})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"

    assert worker.run_once(supa) == 1 and len(ran) == 1
    assert ticket(supa)["status"] == "resolved"

    back = api.post("/remediation/rollback", headers=admin["h"],
                    json={"remediation_id": rid, "totp_code": admin["code"]()})
    assert back.status_code == 200 and back.json()["status"] == "rolled_back" and len(ran) == 2


def test_a_totp_code_works_only_once(api, supa, scanned, admin, audit_actions):
    t = ticket(supa)
    rids = [api.post("/remediation/request", headers=admin["h"], json={
        "ticket_id": t["id"], "asset_ip": META_IP, "action_type": "block_port",
        "params": {"port": p}}).json()["remediation"]["id"] for p in (23, 3306)]
    code = admin["code"]()
    assert api.post("/remediation/approve", headers=admin["h"],
                    json={"remediation_id": rids[0], "totp_code": code}).status_code == 200
    again = api.post("/remediation/approve", headers=admin["h"],
                     json={"remediation_id": rids[1], "totp_code": code})
    assert again.status_code == 403 and "already used" in again.text
    assert "totp.replay_refused" in audit_actions()


def test_viewer_cannot_request_a_fix(api, supa, scanned, viewer):
    t = ticket(supa)
    r = api.post("/remediation/request", headers=viewer["h"], json={
        "ticket_id": t["id"], "asset_ip": META_IP, "action_type": "block_port",
        "params": {"port": 23}})
    assert r.status_code == 403 and supa.rows("remediations") == []


def test_request_errors_are_400(api, supa, scanned, analyst):
    t = ticket(supa)
    for body in ({"asset_ip": "8.8.8.8", "action_type": "block_port", "params": {"port": 23}},
                 {"asset_ip": META_IP, "action_type": "block_port", "params": {"port": 22}},
                 {"asset_ip": META_IP, "action_type": "nope", "params": {}}):
        r = api.post("/remediation/request", headers=analyst["h"],
                     json={"ticket_id": t["id"], **body})
        assert r.status_code == 400
    assert api.post("/remediation/request", headers=analyst["h"],
                    json={"asset_ip": META_IP}).status_code == 422


def test_reject_and_rollback_guards(api, supa, scanned, admin, analyst):
    t = ticket(supa)
    rid = api.post("/remediation/request", headers=analyst["h"], json={
        "ticket_id": t["id"], "asset_ip": META_IP, "action_type": "block_port",
        "params": {"port": 23}}).json()["remediation"]["id"]
    assert api.post("/remediation/reject", headers=analyst["h"],
                    json={"remediation_id": rid}).status_code == 403
    assert api.post("/remediation/reject", json={"remediation_id": rid,
                                                 "admin_user_id": admin["id"]}).status_code == 401
    r = api.post("/remediation/rollback", headers=admin["h"],
                 json={"remediation_id": rid, "totp_code": admin["code"]()})
    assert r.status_code == 400                       # never executed -> nothing to undo
    assert api.post("/remediation/reject", headers=admin["h"],
                    json={"remediation_id": rid, "reason": "no"}).status_code == 200
    assert ticket(supa)["status"] == "open"


# ---- 2FA enrolment -----------------------------------------------------------
def test_totp_enroll_first_time(api, supa):
    pytest.importorskip("qrcode")
    user = make_user(supa, "admin", email="new@lab.local", totp=False)
    r = api.post("/totp/enroll", headers=user["h"], json={})
    assert r.status_code == 200 and r.json()["qr"].startswith("data:image/png;base64,")
    assert "otpauth://totp/" in r.json()["otpauth_uri"]
    stored = supa.rows("profiles")[0]
    assert stored["totp_enrolled"] is True and "secret=" + stored["totp_secret"] not in r.json()["otpauth_uri"]
    secret = totp_2fa.open_secret(stored["totp_secret"])
    assert f"secret={secret}" in r.json()["otpauth_uri"]


def test_totp_enroll_is_only_for_yourself(api, supa):
    """Before v14 anyone who knew a user id could enrol 2FA for that user."""
    victim = make_user(supa, "admin", email="victim@lab.local", totp=False)
    other = make_user(supa, "viewer", email="other@lab.local", totp=False)
    assert api.post("/totp/enroll", json={"user_id": victim["id"]}).status_code == 401
    api.post("/totp/enroll", headers=other["h"], json={"user_id": victim["id"]})
    rows = {r["email"]: r for r in supa.rows("profiles")}
    assert rows["victim@lab.local"]["totp_enrolled"] is False        # untouched
    assert rows["other@lab.local"]["totp_enrolled"] is True          # the caller's own


def test_totp_cannot_be_replaced_without_current_code(api, supa, admin, audit_actions):
    pytest.importorskip("qrcode")
    before = supa.rows("profiles")[0]["totp_secret"]
    assert api.post("/totp/enroll", headers=admin["h"], json={}).status_code == 403
    assert api.post("/totp/enroll", headers=admin["h"],
                    json={"current_code": "123"}).status_code == 403
    assert supa.rows("profiles")[0]["totp_secret"] == before
    assert "totp.reenroll_refused" in audit_actions()
    ok = api.post("/totp/enroll", headers=admin["h"], json={"current_code": admin["code"]()})
    assert ok.status_code == 200 and supa.rows("profiles")[0]["totp_secret"] != before


def test_totp_reset_cli(supa, admin, capsys):
    assert totp_2fa.main(["reset", "admin@lab.local"]) == 0
    p = supa.rows("profiles")[0]
    assert p["totp_secret"] is None and p["totp_enrolled"] is False
    assert totp_2fa.main(["reset", "nobody@lab.local"]) == 1
    assert totp_2fa.main([]) == 1


def test_matched_step_accepts_neighbours_only():
    secret = totp_2fa.new_secret()
    t = 1_800_000_000
    totp = pyotp.TOTP(secret)
    assert totp_2fa.matched_step(secret, totp.at(t), now=t) == t // 30
    assert totp_2fa.matched_step(secret, totp.at(t - 30), now=t) == t // 30 - 1
    assert totp_2fa.matched_step(secret, totp.at(t - 90), now=t) is None
    assert totp_2fa.matched_step(secret, "", now=t) is None


def test_actions_need_cloud(api):
    r = api.post("/remediation/approve", headers={"Authorization": "Bearer t-y"},
                 json={"remediation_id": "x", "totp_code": "123456"})
    assert r.status_code == 503


# ---- audit / report / target check -------------------------------------------
def test_audit_verify_includes_bundles(api, supa, viewer, host, monkeypatch):
    from common import db
    monkeypatch.setattr(uplink, "get_service_client", lambda: None)   # offline upload
    uplink.push_scan({"scope": "lab", "summary": {}}, [host])
    r = api.get("/audit/verify", headers=viewer["h"]).json()
    assert r["ok"] is True and r["entries"] >= 1 and "intact" in r["message"]
    assert r["bundles"] == {"checked": 1, "ok": 1, "bad": []}
    assert api.get("/audit/verify").status_code == 401


def test_audit_verify_detects_tampering(api, supa, viewer, host, monkeypatch):
    from pathlib import Path
    monkeypatch.setattr(uplink, "get_service_client", lambda: None)
    uplink.push_scan({"scope": "lab", "summary": {}}, [host])
    f = Path("audit/audit_chain.jsonl")
    f.write_text(f.read_text().replace("uplink.offline", "uplink.edited"))
    r = api.get("/audit/verify", headers=viewer["h"]).json()
    assert r["ok"] is False and "Tampered" in r["message"]


def test_report_pdf_download(api, scanned, viewer):
    pytest.importorskip("reportlab")
    assert api.get("/report/latest.pdf").status_code == 401
    r = api.get("/report/latest.pdf", headers=viewer["h"])
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content[:5] == b"%PDF-"


def test_target_check(api, supa, analyst, viewer, monkeypatch):
    from soar import enroll
    monkeypatch.setattr(enroll, "check_target",
                        lambda ip, os_guess=None: {"ip": ip, "ready": True, "checks": [], "hint": ""})
    assert api.get(f"/targets/{META_IP}/check", headers=analyst["h"]).json()["ready"] is True
    assert api.get(f"/targets/{META_IP}/check", headers=viewer["h"]).status_code == 403

    def boom(ip, os_guess=None):
        raise RuntimeError("Target '8.8.8.8' is OUTSIDE the authorized allowlist.")
    monkeypatch.setattr(enroll, "check_target", boom)
    assert api.get("/targets/8.8.8.8/check", headers=analyst["h"]).status_code == 400


def test_health_stays_public(api):
    assert api.get("/health").status_code == 200


def test_scan_status_shows_live_progress(api, viewer, analyst, monkeypatch):
    import threading
    from scanner import progress
    gate, inside = threading.Event(), threading.Event()
    assert api.get("/scan/status", headers=viewer["h"]).json()["progress"] is None

    def fake(targets=None, full_ports=False):
        progress.start("192.168.56.0/24")
        progress.step("match", "intel/match.py")
        progress.event("Port 21: 6 findings, highest risk 79.0", "high")
        inside.set()
        gate.wait(5)
        progress.finish("done")
        return {"meta": {"host_count": 1}, "uplink": {}}
    monkeypatch.setattr(engine, "run_scan", fake)
    api.post("/scan", headers=analyst["h"], json={})
    assert inside.wait(5)
    p = api.get("/scan/status", headers=viewer["h"]).json()["progress"]
    assert (p["state"], p["step"], p["step_name"], p["tool"]) == \
        ("running", 3, "Match and score", "intel/match.py")
    assert p["events"][-1]["text"] == "Port 21: 6 findings, highest risk 79.0"
    gate.set()
    s = wait_scan(api, viewer["h"])
    assert s["state"] == "done" and s["progress"]["state"] == "done"
    assert api.get("/scan/status").status_code == 401          # needs a login


def test_alerts_mark_read_and_new(api, supa, viewer):
    a = supa.add("notifications", level="high", title="Unknown device", body="x")
    b = supa.add("notifications", level="high", title="Watchlisted CVE found", body="y")
    assert api.post("/notifications/read", json={"all": True}).status_code == 401
    assert api.post("/notifications/read", headers=viewer["h"], json={}).status_code == 400
    r = api.post("/notifications/read", headers=viewer["h"], json={"ids": [a["id"]]}).json()
    assert r == {"updated": 1}
    assert [n["read"] for n in supa.rows("notifications")] == [True, False]
    r = api.post("/notifications/read", headers=viewer["h"], json={"all": True}).json()
    assert r == {"updated": 1} and all(n["read"] for n in supa.rows("notifications"))
    r = api.post("/notifications/read", headers=viewer["h"],
                 json={"ids": [b["id"]], "read": False}).json()
    assert r == {"updated": 1}
    assert [n["read"] for n in supa.rows("notifications")] == [True, False]
