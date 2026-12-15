"""Live results: during a scan each finished stage of a host is written at once
(scanner/uplink.push_progress), so the dashboard fills in while the scan runs.
A partial upload only adds and updates; the final upload still decides what is
closed or fixed and still raises every alert exactly once."""
import pytest

from scanner import engine, uplink
from tests.conftest import META_IP
from tests.test_engine_e2e import lab  # noqa: F401  (fixture)
from tests.test_uplink import META, changes, push, scored, titles


def test_scan_shows_ports_and_cves_before_the_slow_checks(lab, supa, monkeypatch):
    seen = {}
    real = engine.default_creds.check_host

    def spy(ip, services):                       # stage 2 starts: what is visible now?
        seen["vulns"] = [dict(v) for v in supa.rows("vulnerabilities")]
        seen["scans"] = [dict(s) for s in supa.rows("scans")]
        return real(ip, services)
    monkeypatch.setattr(engine.default_creds, "check_host", spy)

    r = engine.run_scan([META_IP])
    assert "CVE-2011-2523" in {v["cve_id"] for v in seen["vulns"]}
    assert all(v["ml_risk_score"] for v in seen["vulns"])
    assert seen["scans"][0]["status"] == "running"
    rows = supa.rows("scans")
    assert len(rows) == 1 and rows[0]["status"] == "completed"     # one scan, one row
    assert r["uplink"]["scan_id"] == rows[0]["id"]
    assert all("_before" not in h for h in r["hosts"])


def test_live_upload_closes_nothing_final_upload_does(supa):
    push(supa, scored())
    before_alerts = len(supa.rows("notifications"))
    after = scored()
    after["services"] = [s for s in after["services"] if s["port"] != 21]
    after["vulnerabilities"] = [v for v in after["vulnerabilities"] if v["port"] != 21]

    ctx = {"scope": "lab"}
    uplink.push_progress(ctx, after, "ports")
    ftp = next(s for s in supa.rows("services") if s["port"] == 21)
    vuln = next(v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523")
    assert ftp["state"] == "open" and vuln["status"] == "open"
    assert changes(supa, "port_closed") == [] and len(supa.rows("notifications")) == before_alerts

    uplink.push_scan(META, [after], scan_id=ctx["scan_id"])
    ftp = next(s for s in supa.rows("services") if s["port"] == 21)
    vuln = next(v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523")
    assert ftp["state"] == "closed" and vuln["status"] == "remediated"
    assert len(changes(supa, "port_closed")) == 1
    assert len(supa.rows("scans")) == 2


def test_new_port_is_still_reported_once_after_live_results(supa):
    push(supa, scored())
    after = scored()
    after["services"].append({"port": 8080, "protocol": "tcp", "state": "open",
                              "service_name": "http", "product": "Tomcat", "version": "5.5",
                              "cpe": "", "banner": ""})
    ctx = {}
    uplink.push_progress(ctx, after, "ports")
    assert changes(supa, "port_opened") == []
    uplink.push_scan(META, [after], scan_id=ctx["scan_id"])
    assert len(changes(supa, "port_opened")) == 1
    assert titles(supa).count("New open port") == 1


def test_new_device_alert_once_with_live_results(supa):
    h = scored()
    ctx = {}
    uplink.push_progress(ctx, h, "ports")
    assert len(supa.rows("assets")) == 1 and len(supa.rows("vulnerabilities")) == 2
    assert supa.rows("scans")[0]["status"] == "running" and supa.rows("notifications") == []
    uplink.push_progress(ctx, h, "default_creds")            # a second stage: no duplicates
    assert len(supa.rows("vulnerabilities")) == 2 and len(supa.rows("services")) == 4

    out = uplink.push_scan(META, [h], scan_id=ctx["scan_id"])
    assert out["rogue"] == 1 and titles(supa).count("Rogue / unknown device") == 1
    assert [c["kind"] for c in changes(supa)] == ["new_asset"]
    assert len(supa.rows("scans")) == 1 and supa.rows("scans")[0]["status"] == "completed"
    assert "_before" not in h


def test_live_results_skip_a_failed_port_scan(supa):
    ctx = {}
    uplink.push_progress(ctx, scored(scan_ok=False), "ports")
    assert supa.rows("assets") == [] and "scan_id" not in ctx


def test_live_results_offline_do_nothing(host):
    ctx = {}
    uplink.push_progress(ctx, host, "ports")                 # no Supabase configured
    assert ctx == {} and "_before" not in host


def test_crash_after_live_results_marks_the_scan_failed(lab, supa, monkeypatch):
    def boom(ip, services):
        raise RuntimeError("tool crashed")
    monkeypatch.setattr(engine, "_try_tools", boom)
    with pytest.raises(RuntimeError):
        engine.run_scan([META_IP])
    rows = supa.rows("scans")
    assert len(rows) == 1 and rows[0]["status"] == "failed"
    assert "tool crashed" in rows[0]["summary"]["error"]
    assert supa.rows("vulnerabilities")                      # what was found stays visible
