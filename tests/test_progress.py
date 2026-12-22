"""Live scan progress (scanner/progress.py): the 7 steps, the tool in use and
"Found so far", for the dashboard (GET /scan/status -> progress)."""
import json

import pytest

from scanner import engine, progress
from tests.conftest import META_IP
from tests.test_engine_e2e import lab  # noqa: F401  (fixture)


# ---- the module ----------------------------------------------------------------
def test_nothing_before_the_first_scan():
    assert progress.current() is None


def test_steps_events_totals_and_finish():
    progress.start("192.168.56.0/24")
    s = progress.current()
    assert s["state"] == "running" and s["step"] == 0 and s["step_count"] == 7
    assert [x["name"] for x in s["steps"]] == ["Find machines", "Scan ports", "Match and score",
                                               "Try default logins", "Check settings",
                                               "Check file sharing", "Save results"]
    progress.step("match", "intel/match.py")
    progress.event("Port 21: 6 findings, highest risk 79.0", "high")
    progress.event("bad level is shown as info", "nonsense")
    progress.totals(open_ports=25, findings=828, kev=8, unknown_key=5)
    s = progress.current()
    assert (s["step"], s["step_key"], s["step_name"], s["tool"]) == \
        (3, "match", "Match and score", "intel/match.py")
    assert [e["level"] for e in s["events"]] == ["high", "info"]
    assert s["events"][0]["step"] == "match"
    assert s["totals"] == {"machines": 0, "open_ports": 25, "findings": 828, "kev": 8}
    progress.finish("done")
    s = progress.current()
    assert s["state"] == "done" and s["finished_at"] and s["tool"] == ""


def test_unknown_step_is_ignored():
    progress.start("lab")
    progress.step("hack-the-planet", "x")
    assert progress.current()["step"] == 0


def test_only_the_newest_events_are_kept():
    progress.start("lab")
    for i in range(progress.MAX_EVENTS + 15):
        progress.event(f"line {i}")
    ev = progress.current()["events"]
    assert len(ev) == progress.MAX_EVENTS and ev[-1]["text"] == f"line {progress.MAX_EVENTS + 14}"


def test_calls_before_start_do_nothing():
    progress.step("ports")
    progress.event("x")
    progress.finish("done")
    assert progress.current() is None


def test_a_scan_in_another_process_is_read_from_the_file():
    progress.start("lab")
    progress.step("ports", "nmap ...")
    on_disk = json.loads(progress.PATH.read_text(encoding="utf-8"))
    assert on_disk["step_key"] == "ports"
    progress.reset_for_tests()                     # this process knows nothing ...
    assert progress.current()["step_key"] == "ports"   # ... the CLI scan's file is used


def test_newer_scan_of_another_process_wins():
    progress.start("old scan")
    progress.finish("done")
    newer = dict(progress.current(), run="other", started_at="2999-01-01T00:00:00Z",
                 scope="cli scan")
    progress.PATH.write_text(json.dumps(newer), encoding="utf-8")
    assert progress.current()["scope"] == "cli scan"


def test_a_broken_file_never_breaks_anything():
    progress.PATH.parent.mkdir(parents=True, exist_ok=True)
    progress.PATH.write_text("{not json", encoding="utf-8")
    assert progress.current() is None
    progress.start("lab")
    assert progress.current()["scope"] == "lab"


@pytest.mark.parametrize("risk,level", [(87.4, "critical"), (80, "critical"), (79, "high"),
                                        (60, "high"), (54, "medium"), (35, "low"),
                                        (0, "info"), (None, "info")])
def test_level_for_risk(risk, level):
    assert progress.level_for_risk(risk) == level


# ---- during a real (fake-lab) scan ----------------------------------------------
def test_scan_reports_every_step_in_order(lab, monkeypatch):
    seen = []
    real_step = progress.step

    def spy(key, tool=""):
        seen.append((key, tool))
        real_step(key, tool)
    monkeypatch.setattr(progress, "step", spy)

    engine.run_scan([META_IP])
    keys = [k for k, _ in seen]
    assert keys[0] == "discover" and keys[-1] == "save"
    order = [k for k, _ in progress.STEPS]
    assert [order.index(k) for k in keys] == sorted(order.index(k) for k in keys)
    assert set(keys) == set(order)                  # all 7 steps
    tools = dict(seen)
    assert tools["ports"].startswith("nmap -sS -sV") and tools["ports"].endswith(META_IP)
    assert "<50 common ports>" in tools["ports"]

    s = progress.current()
    assert s["state"] == "done" and s["step_key"] == "save"
    assert s["scan_id"] is None                     # offline: no scan row
    assert s["machine"] == META_IP and s["machine_count"] == 1
    assert s["totals"] == {"machines": 1, "open_ports": 3, "findings": 2, "kev": 1}
    text = [e["text"] for e in s["events"]]
    assert "1 machine answered: " + META_IP in text
    assert "Port 21 is open: vsftpd 2.3.4" in text
    assert "SSH on port 22 accepts the login 'msfadmin'" in text
    assert any(t.startswith("Port 21: 1 finding, highest risk ") for t in text)
    assert "Saving 2 findings" in text
    assert text[-1].startswith("Scan finished in ") and "2 findings on 1 machine" in text[-1]
    assert not any("msfadmin" in t and "password" in t.lower() for t in text)  # no password shown


def test_a_failed_scan_says_why(lab, monkeypatch):
    def boom(ip, services):
        raise RuntimeError("tool crashed")
    monkeypatch.setattr(engine, "_try_tools", boom)
    with pytest.raises(RuntimeError):
        engine.run_scan([META_IP])
    s = progress.current()
    assert s["state"] == "failed" and "tool crashed" in s["error"]
    assert s["events"][-1]["level"] == "critical" and "tool crashed" in s["events"][-1]["text"]


def test_no_machine_answered(lab):
    engine.run_scan(["192.168.56.77"])
    s = progress.current()
    assert s["state"] == "done" and s["totals"]["machines"] == 0
    assert any(e["text"].startswith("No machine answered") for e in s["events"])


def test_missing_tool_is_said_on_screen(monkeypatch, set_env):
    set_env(SCAN_NUCLEI="true", SCAN_NETEXEC="true")
    from scanner import nuclei_scan, netexec_check
    monkeypatch.setattr(nuclei_scan, "binary", lambda: None)
    monkeypatch.setattr(netexec_check, "binary", lambda: None)
    progress.start("lab")
    assert engine._try_tools(META_IP, [{"port": 445}]) == []
    s = progress.current()
    assert s["step_key"] == "sharing" and s["tool"].startswith(f"nxc smb {META_IP} --port 445")
    text = [e["text"] for e in s["events"]]
    assert any(t.startswith("Nuclei is not installed") for t in text)
    assert any(t.startswith("NetExec is not installed") for t in text)


def test_switched_off_tool_is_said_on_screen(set_env):
    set_env(SCAN_NUCLEI="false", SCAN_NETEXEC="false")
    progress.start("lab")
    engine._try_tools(META_IP, [])
    text = [e["text"] for e in progress.current()["events"]]
    assert any(t.startswith("Nuclei is switched off") for t in text)
    assert any(t.startswith("NetExec is switched off") for t in text)


def test_tool_findings_are_listed(monkeypatch, set_env):
    set_env(SCAN_NUCLEI="true", SCAN_NETEXEC="true")
    from scanner import nuclei_scan, netexec_check
    monkeypatch.setattr(nuclei_scan, "check_host", lambda ip, s: [
        {"title": "PostgreSQL empty password", "port": 5432, "severity": "critical",
         "finding_key": "nuclei:pg"}])
    monkeypatch.setattr(netexec_check, "check_host", lambda ip, s: [])
    progress.start("lab")
    found = engine._try_tools(META_IP, [{"port": 5432}])
    assert len(found) == 1
    ev = progress.current()["events"]
    assert ("PostgreSQL empty password on port 5432", "critical") in \
        [(e["text"], e["level"]) for e in ev]
    assert "Nuclei finished with 1 finding" in [e["text"] for e in ev]
    assert "NetExec finished with 0 findings" in [e["text"] for e in ev]


def test_scan_row_is_reported_for_the_dashboard(lab, supa):
    r = engine.run_scan([META_IP])
    assert progress.current()["scan_id"] == r["uplink"]["scan_id"] == supa.rows("scans")[0]["id"]
