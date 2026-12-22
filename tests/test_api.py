"""API gateway: every endpoint, through real HTTP requests (FastAPI TestClient)."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient             # noqa: E402

from api import main                                   # noqa: E402
from scanner import engine, uplink                     # noqa: E402
from tests.conftest import META_IP, make_host, make_user  # noqa: E402


@pytest.fixture
def api():
    return TestClient(main.app)


@pytest.fixture
def admin(supa):
    return make_user(supa, "admin")


@pytest.fixture
def analyst(supa):
    return make_user(supa, "analyst")


@pytest.fixture
def viewer(supa):
    return make_user(supa, "viewer")


@pytest.fixture
def scanned(supa):
    from ml.risk_score import score_host
    h = score_host(make_host())
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    return h


# ---- health / scope ----------------------------------------------------------
def test_health_offline(api):
    r = api.get("/health").json()
    assert r == {"ok": True, "cloud": False, "authorized": True}   # public: nothing more


def test_status_needs_login_and_has_engine_details(api, supa, viewer):
    assert api.get("/status").status_code == 401
    r = api.get("/status", headers=viewer["h"]).json()
    assert r["scope"] == ["192.168.56.0/24", "127.0.0.1/32"]
    assert r["model"]["engine"] == "epss-only" and r["model"]["trained"] is False
    assert r["intel"]["cves"] == 0
    assert r["intel"]["stale"] is True and set(r["intel"]["stale_feeds"]) == {"kev", "epss"}
    assert r["scan"]["state"] in ("idle", "done", "failed")


def test_health_reports_cloud(api, supa):
    assert api.get("/health").json()["cloud"] is True


def test_get_scope(api, viewer):
    r = api.get("/scope", headers=viewer["h"]).json()
    assert r["allowed_ranges"] == ["192.168.56.0/24", "127.0.0.1/32"]
    assert r["env_master_switch"] is True and r["max_prefix"] == 22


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


# ---- audit / report -------------------------------------------
def test_audit_verify_includes_bundles(api, supa, viewer, host, monkeypatch):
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
