"""Notifications, the launcher helpers, and project hygiene checks."""
import ast
import sys
from pathlib import Path

from common.notify import notify

ROOT = Path(__file__).resolve().parent.parent


# ---- notifications -----------------------------------------------------------
def test_notify_stores_a_row(supa):
    out = notify(supa, "high", "Rogue device", "192.168.56.50 appeared", "/assets")
    assert out["stored"] is True
    assert supa.rows("notifications")[0] == dict(supa.rows("notifications")[0], level="high",
                                                 title="Rogue device", link="/assets")


def test_notify_never_raises(supa):
    supa.fail_tables.add("notifications")
    assert notify(supa, "high", "x")["stored"] is False
    assert notify(None, "high", "x")["stored"] is False


def test_unknown_level_becomes_info(supa):
    notify(supa, "shouting", "x")
    assert supa.rows("notifications")[0]["level"] == "info"


# ---- launcher helpers --------------------------------------------------------
def test_sync_lab_runs_all_feeds_and_survives_one_failure(monkeypatch):
    from intel import cli, sync_cpe, sync_epss, sync_kev
    monkeypatch.setattr(sync_kev, "sync", lambda: 1100)
    monkeypatch.setattr(sync_cpe, "sync", lambda cpes=None: 42)

    def epss_down():
        raise RuntimeError("no internet")
    monkeypatch.setattr(sync_epss, "sync", epss_down)
    r = cli.sync_lab()
    assert r["kev"] == {"ok": True, "rows": 1100} and r["cpe"] == {"ok": True, "rows": 42}
    assert r["epss"]["ok"] is False and "no internet" in r["epss"]["error"]
    assert cli.main(["sync-lab"]) == 1
    monkeypatch.setattr(sync_epss, "sync", lambda: 250000)
    assert cli.main(["sync-lab"]) == 0


def test_intel_status_counts():
    from intel import cli
    s = cli.intel_status()
    assert (s["cves"], s["kev"], s["epss"]) == (0, 0, 0) and s["last_sync"] == {}


def test_service_runner_writes_log(tmp_path, monkeypatch):
    import runpy
    from common import svc
    monkeypatch.setattr(sys, "stdout", sys.stdout)
    monkeypatch.setattr(sys, "stderr", sys.stderr)
    monkeypatch.setattr(sys, "argv", list(sys.argv))
    monkeypatch.setattr(runpy, "run_module", lambda *a, **k: print("service says hello"))
    assert svc.main(["demo", "some.module", "--flag"]) == 0
    sys.stdout.flush()
    text = (tmp_path / "logs" / "demo.log").read_text()
    assert "starting some.module --flag" in text and "service says hello" in text
    sys.stdout.close()                       # the log file (Windows cannot delete an open file)


# ---- project hygiene ---------------------------------------------------------
PY_FILES = [p for p in ROOT.rglob("*.py")
            if not {".venv", "node_modules", ".next", ".git", "tools"} & set(p.parts)]


def test_every_python_file_compiles():
    for p in PY_FILES:
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    assert len(PY_FILES) > 60


# start of a Supabase JWT / a private key file (split so this file does not match itself)
SECRET_MARKERS = ("eyJ" + "hbGciOi", "BEGIN RSA " + "PRIVATE KEY", "BEGIN OPENSSH " + "PRIVATE KEY")


def test_no_secret_is_committed_in_source():
    """Keys belong in .env only (which git ignores)."""
    bad = []
    for p in PY_FILES + list((ROOT / "dashboard").glob("lib/*.ts")):
        text = p.read_text(encoding="utf-8", errors="replace")
        if any(marker in text for marker in SECRET_MARKERS):
            bad.append(str(p.relative_to(ROOT)))
    assert bad == []
    ignore = (ROOT / ".gitignore").read_text()
    for line in (".env", "secrets/", "data/", "logs/", ".venv/"):
        assert line in ignore


def test_env_example_lists_every_setting_without_values():
    example = (ROOT / ".env.example").read_text()
    for key in ("ALLOWED_RANGES", "AUTHORIZED_LAB_ONLY", "SUPABASE_SERVICE_ROLE_KEY", "AES_KEY_B64",
                "HMAC_KEY", "NETWORK_MODE", "SCOPE_SOURCE", "SCAN_HOST_TIMEOUT",
                "NEXT_PUBLIC_SUPABASE_URL", "NEXT_PUBLIC_API_URL"):
        assert f"{key}=" in example
    assert "eyJ" not in example


def test_schema_and_migration_define_the_new_tables():
    for f in ("supabase/schema.sql", "supabase/migrations/004_trend_changes.sql"):
        sql = (ROOT / f).read_text()
        for table in ("risk_history", "asset_changes"):
            assert f"create table if not exists public.{table}" in sql
            assert f"alter table public.{table}" in sql and "enable row level security" in sql


def test_requirements_pin_every_package():
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        line = line.split("#")[0].strip()
        if line:
            assert "==" in line, f"unpinned requirement: {line}"
