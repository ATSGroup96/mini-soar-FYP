"""run.bat clear-results: deletes previous scan results only after the user
types DELETE, keeps the devices (unless 'all'), never runs during a scan, and
leaves an audit entry."""
import builtins

from scanner import cli, engine
from tests.test_uplink import push, scored

RESULTS = ("vulnerabilities", "tls_certs", "services", "asset_changes", "risk_history", "scans")


def filled(supa):
    push(supa, scored())
    assert supa.rows("vulnerabilities") and supa.rows("services") and supa.rows("scans")


def test_nothing_is_deleted_without_typing_DELETE(supa, monkeypatch):
    filled(supa)
    monkeypatch.setattr(builtins, "input", lambda _prompt="": "yes")
    assert cli.main(["clear-results"]) == 1
    assert len(supa.rows("vulnerabilities")) == 2 and len(supa.rows("assets")) == 1


def test_clear_keeps_the_devices_and_empties_their_score(supa, monkeypatch, audit_actions):
    filled(supa)
    monkeypatch.setattr(builtins, "input", lambda _prompt="": "DELETE")
    assert cli.main(["clear-results"]) == 0
    assert all(supa.rows(t) == [] for t in RESULTS)
    asset = supa.rows("assets")[0]
    assert asset["risk_score"] is None and asset["risk_grade"] is None
    assert "results.clear" in audit_actions()


def test_clear_all_also_deletes_the_devices(supa):
    filled(supa)
    assert cli.main(["clear-results", "--all", "--yes"]) == 0
    assert supa.rows("assets") == [] and supa.rows("vulnerabilities") == []


def test_next_scan_after_clear_fills_everything_again(supa):
    filled(supa)
    cli.main(["clear-results", "--yes"])
    push(supa, scored())
    assert len(supa.rows("vulnerabilities")) == 2 and len(supa.rows("assets")) == 1
    assert supa.rows("assets")[0]["risk_grade"] in "ABCDF"


def test_refused_while_a_scan_runs(supa, monkeypatch):
    filled(supa)
    monkeypatch.setattr(engine, "scan_running", lambda: True)
    assert cli.main(["clear-results", "--yes"]) == 2
    assert len(supa.rows("vulnerabilities")) == 2


def test_without_supabase_nothing_to_clear():
    assert cli.main(["clear-results", "--yes"]) == 1
