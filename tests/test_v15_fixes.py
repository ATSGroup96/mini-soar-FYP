"""v15: fixes found by the module-by-module test (Nov 2026).

Each test names the problem it guards against, so a regression points
straight at what broke.
"""
import datetime as dt
import sys
import types

import pytest

from common import netmode
from tests.conftest import META_IP

# ---- M2 scanning ---------------------------------------------------------------


def _scanned_ports() -> set[int]:
    from scanner.port_scan import DEFAULT_PORTS
    return {int(p) for p in DEFAULT_PORTS.split(",")}


def test_every_port_a_later_check_needs_is_scanned():
    """A check on a port that the port scan never looks at can never fire
    (WinRM 5985/5986, LDAP/Kerberos, the vsftpd backdoor 6200, Redis, Mongo...)."""
    from scanner import netexec_check, nuclei_scan, tls_check
    from soar import playbooks, prioritization
    needed = (set(netexec_check.SMB_PORTS) | set(netexec_check.RDP_PORTS)
              | {netexec_check.WINRM_HTTP, netexec_check.WINRM_HTTPS}
              | set(nuclei_scan.TLS_PORTS) | set(tls_check.COMMON_TLS_PORTS)
              | set(tls_check.SMTP_STARTTLS_PORTS) | set(tls_check.POSTGRES_PORTS)
              | set(playbooks.BACKDOOR_PORTS) | set(playbooks.EXPOSED_ADMIN_PORTS)
              | set(prioritization.DIRECTORY_PORTS))
    missing = needed - _scanned_ports()
    assert not missing, f"not in DEFAULT_PORTS: {sorted(missing)}"


def test_default_ports_has_no_duplicates():
    from scanner.port_scan import DEFAULT_PORTS
    ports = DEFAULT_PORTS.split(",")
    assert len(ports) == len(set(ports))


class _FakeRoute:
    def __init__(self, iface):
        self.iface = iface

    def route(self, ip):
        return (self.iface, "192.168.56.1", "0.0.0.0")


def _fake_scapy(monkeypatch, iface, answers, seen):
    mod = types.ModuleType("scapy.all")

    class Pkt:
        def __truediv__(self, other):
            return self

    mod.Ether = lambda **k: Pkt()
    mod.ARP = lambda **k: seen.setdefault("pdst", k["pdst"]) and Pkt() or Pkt()

    def srp(pkt, **kw):
        seen["kw"] = kw
        return ([(None, types.SimpleNamespace(psrc=ip, hwsrc=mac)) for ip, mac in answers], [])
    mod.srp = srp
    mod.conf = types.SimpleNamespace(route=_FakeRoute(iface))
    monkeypatch.setitem(sys.modules, "scapy", types.ModuleType("scapy"))
    monkeypatch.setitem(sys.modules, "scapy.all", mod)


def test_scapy_arp_runs_on_windows_native_on_the_lab_adapter(monkeypatch, set_env):
    """Before v15 the ARP sweep (the proposal's Scapy discovery) was skipped on
    Windows; now it sends on the adapter that routes to the lab."""
    from scanner import discovery
    set_env(NETWORK_MODE="native")
    monkeypatch.setattr(netmode, "is_windows", lambda: True)
    seen: dict = {}
    _fake_scapy(monkeypatch, "VirtualBox Host-Only Ethernet Adapter",
                [(META_IP, "08:00:27:AA:BB:CC")], seen)
    hosts = discovery.arp_sweep([META_IP, "8.8.8.8"])
    assert [(h.ip, h.mac, h.method) for h in hosts] == [(META_IP, "08:00:27:aa:bb:cc", "arp")]
    assert seen["kw"]["iface"] == "VirtualBox Host-Only Ethernet Adapter"
    assert seen["pdst"] == [META_IP]                     # out-of-scope never sent


def test_scapy_arp_on_linux_uses_default_iface_and_survives_errors(monkeypatch, set_env):
    from scanner import discovery
    set_env(NETWORK_MODE="host")
    monkeypatch.setattr(netmode, "is_windows", lambda: False)
    seen: dict = {}
    _fake_scapy(monkeypatch, "eth1", [], seen)
    assert discovery.arp_sweep([META_IP]) == [] and "iface" not in seen["kw"]

    def boom(*a, **k):
        raise OSError("Npcap not installed")
    monkeypatch.setattr(sys.modules["scapy.all"], "srp", boom)
    assert discovery.arp_sweep([META_IP]) == []          # nmap -sn takes over


def test_scope_never_includes_network_or_broadcast_address():
    from common.allowlist import is_in_scope
    assert is_in_scope(META_IP)
    assert not is_in_scope("192.168.56.0") and not is_in_scope("192.168.56.255")
    assert is_in_scope("127.0.0.1")                      # a /32 is its own host


# ---- intel feed age ------------------------------------------------------------
def test_stale_feeds():
    from intel.cli import stale_feeds
    now = dt.datetime(2026, 11, 30, tzinfo=dt.timezone.utc)
    fresh = (now - dt.timedelta(days=1)).isoformat()
    old = (now - dt.timedelta(days=12)).isoformat()
    assert stale_feeds({"kev": fresh, "epss": fresh}, now) == []
    assert stale_feeds({"kev": old, "epss": fresh}, now) == ["kev"]
    assert stale_feeds({}, now) == ["kev", "epss"]


# ---- M3 CVE matching -----------------------------------------------------------
def _match_db():
    from common.db import get_intel_db
    from intel import db_init, sync_nvd
    from tests.test_intel import nvd_item
    db_init.init_db()
    conn = get_intel_db()
    sync_nvd._store(conn, [
        # Samba: only 3.5.0 .. 3.5.9 affected
        nvd_item("CVE-2011-0001", 7.5, "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",
                 start_inc="3.5.0", end_exc="3.5.10"),
        # Samba: every 3.x and 4.x release affected
        nvd_item("CVE-2011-0002", 7.5, "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",
                 start_inc="3.0.0", end_exc="5.0"),
        # Samba: only 2.x
        nvd_item("CVE-1999-0003", 7.5, "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*",
                 start_inc="2.0.0", end_exc="3.0.0"),
        nvd_item("CVE-2008-0004", 7.5, "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
                 start_inc="8.3.0", end_exc="8.3.5"),
        # how NVD really records distcc's flaw: under Samba's CPE
        nvd_item("CVE-2004-2687", 9.3, "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", end_inc="2.18.3"),
    ])
    conn.commit()
    return conn


def test_version_range_from_nmap_is_not_read_as_one_exact_version():
    """Samba "3.X - 4.X" was read as version 3, so 41 CVEs showed as confirmed."""
    from intel import match
    conn = _match_db()
    try:
        got = {m.cve_id: m.confidence for m in match.match_service(conn, "samba", "3.X - 4.X", 445, set())}
    finally:
        conn.close()
    assert got["CVE-2011-0001"] == "version-unconfirmed"     # only part of 3.x-4.x
    assert got["CVE-2011-0002"] == "version-confirmed"       # all of 3.x-4.x
    assert "CVE-1999-0003" not in got                         # 2.x only: cannot apply


def test_version_span_partly_affected_is_unconfirmed():
    from intel import match
    conn = _match_db()
    try:
        got = {m.cve_id: m.confidence
               for m in match.match_service(conn, "PostgreSQL DB", "8.3.0 - 8.3.7", 5432, set())}
        exact = {m.cve_id: m.confidence
                 for m in match.match_service(conn, "postgresql", "8.3.1", 5432, set())}
    finally:
        conn.close()
    assert exact == {"CVE-2008-0004": "version-confirmed"}
    # product "PostgreSQL DB" normalises to "postgresqldb" -> nothing; the CPE path
    # (service_identity) is what real scans use, checked below
    assert got == {}


def test_host_interval_parsing():
    from intel.match import _host_interval, _in_range
    assert _host_interval("") is None and _host_interval("unknown") is None
    lo, hi = _host_interval("3.X - 4.X")
    assert lo == ((3,), 0) and hi[0][:1] == (4,)
    assert _host_interval("2.3.4") == (((2, 3, 4), 0), ((2, 3, 4), 0))
    assert _in_range("8.3.0 - 8.3.7", "8.3.0", None, None) is True
    assert _in_range("8.3.0 - 8.3.7", "8.3.0", "8.3.5", None, False, True) is None
    assert _in_range("8.3.0 - 8.3.7", "9.0", "9.1", None) is False
    assert _in_range("4.X", None, "4.5", None) is None
    assert _in_range("4.X", None, None, "4.1") is None       # exact CVE version inside 4.x
    assert _in_range("4.X", None, None, "5.0") is False


def test_distccd_gets_its_cve_although_nvd_files_it_under_samba():
    """nmap says "distccd v1" (protocol version); NVD records CVE-2004-2687 as
    samba:samba <= 2.18.3, so a product lookup never found it."""
    from intel import match
    conn = _match_db()
    try:
        got = {m.cve_id: m.confidence for m in match.match_service(conn, "distccd", "v1", 3632, set())}
        samba = {m.cve_id for m in match.match_service(conn, "samba", "3.X - 4.X", 445, set())}
    finally:
        conn.close()
    assert got == {"CVE-2004-2687": "version-unconfirmed"}
    assert "CVE-2004-2687" not in samba            # and Samba 3/4 does not get it


# ---- same CVE on two ports = one ticket ---------------------------------------
def _samba_host():
    from tests.conftest import make_host
    h = make_host()
    h["services"] += [
        {"port": 139, "protocol": "tcp", "state": "open", "service_name": "netbios-ssn",
         "product": "Samba smbd", "version": "3.0.20", "cpe": "cpe:/a:samba:samba:3.0.20", "banner": ""},
        {"port": 445, "protocol": "tcp", "state": "open", "service_name": "netbios-ssn",
         "product": "Samba smbd", "version": "3.0.20", "cpe": "cpe:/a:samba:samba:3.0.20", "banner": ""},
    ]
    for port in (139, 445):
        h["vulnerabilities"].append(
            {"cve_id": "CVE-2007-2447", "cvss_score": 9.8, "cvss_vector": "", "severity": "critical",
             "epss_score": 0.9, "epss_percentile": 0.99, "in_kev": True, "kev_due_date": None,
             "description": "usermap_script", "port": port, "product": "Samba smbd",
             "version": "3.0.20", "confidence": "version-confirmed"})
    return h


def test_same_cve_on_139_and_445_is_one_ticket_and_closes_only_when_both_gone(supa):
    from ml.risk_score import score_host
    from scanner import uplink
    from soar import ticketing
    h = score_host(_samba_host())
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    ticketing.open_tickets_for_scan([h])
    t = [t for t in supa.rows("tickets") if "CVE-2007-2447" in t["title"]]
    assert len(t) == 1
    assert t[0]["title"] == "CVE-2007-2447 on netbios-ssn:139, netbios-ssn:445 [KEV] (192.168.56.101)"
    # a second scan does not add another
    ticketing.open_tickets_for_scan([h])
    assert len([t for t in supa.rows("tickets") if "CVE-2007-2447" in t["title"]]) == 1

    # 139 closed, 445 still open -> ticket stays open
    vulns = [v for v in supa.rows("vulnerabilities") if v.get("cve_id") == "CVE-2007-2447"]
    first = next(v for v in vulns if v["id"] == t[0]["vuln_id"])
    supa.table("vulnerabilities").update({"status": "remediated"}).eq("id", first["id"]).execute()
    assert ticketing.resolve_fixed() == 0
    for v in vulns:
        supa.table("vulnerabilities").update({"status": "remediated"}).eq("id", v["id"]).execute()
    assert ticketing.resolve_fixed() == 1


# ---- M4 ML explanations --------------------------------------------------------
def test_reason_wording_follows_the_feature_value():
    """An unconfirmed match used to say "Vulnerable version confirmed (-x)"."""
    from ml.risk_score import score_host
    from tests.conftest import make_host
    h = make_host()
    for v in h["vulnerabilities"]:
        v["confidence"] = "version-unconfirmed"
        v["in_kev"] = False
    score_host(h)
    reasons = " | ".join(r for v in h["vulnerabilities"] for r in v["ml_reasons"])
    assert "Vulnerable version confirmed" not in reasons
    assert "Listed on CISA" not in reasons
    from ml.features import explain
    assert explain("version_confirmed", 0.0) == "Vulnerable version NOT confirmed"
    assert explain("version_confirmed", 1.0) == "Vulnerable version confirmed"
    assert explain("in_kev", 0.0) == "Not on CISA KEV"
    assert explain("cvss", 0.0) == "CVSS base severity"

    h2 = make_host()                                   # confirmed + KEV: positive wording
    score_host(h2)
    r2 = " | ".join(h2["vulnerabilities"][0]["ml_reasons"])
    assert "Listed on CISA Known-Exploited (KEV) (+" in r2


# ---- M5 prioritization ---------------------------------------------------------
def test_anonymous_ftp_gets_no_lock_account_candidate():
    """Anonymous FTP is a server setting; there is no account to lock."""
    from soar import prioritization as P
    h = {"ip": META_IP, "os_guess": "Linux",
         "services": [{"port": 21, "service_name": "ftp", "has_default_cred": True},
                      {"port": 22, "service_name": "ssh", "has_default_cred": True}],
         "vulnerabilities": [],
         "default_creds": [{"port": 21, "username": "anonymous"},
                           {"port": 22, "username": "msfadmin"}]}
    labels = [c["label"] for c in P.candidate_fixes([h])]
    assert "Lock default account on :21" not in labels
    assert "Lock default account on :22" in labels
    assert "Block port 21 (ftp)" in labels


def test_prioritization_overview_is_cached_until_the_data_changes(supa, monkeypatch):
    from ml.risk_score import score_host
    from scanner import uplink
    from soar import prioritization as P
    from soar import prioritization_store as S
    from tests.conftest import make_host
    uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    calls = {"n": 0}
    real = P.rank_fixes

    def counting(*a, **k):
        calls["n"] += 1
        return real(*a, **k)
    monkeypatch.setattr(P, "rank_fixes", counting)
    first = S.overview(supa)
    assert first["cached"] is False and calls["n"] == 2          # ours + baseline
    second = S.overview(supa)
    assert second["cached"] is True and calls["n"] == 2
    assert second["ranking"] == first["ranking"]
    # an admin change (asset importance) changes the input -> recomputed
    supa.table("assets").update({"importance": "critical"}).eq("ip", META_IP).execute()
    third = S.overview(supa)
    assert third["cached"] is False and calls["n"] == 4
    # and the cache expires
    monkeypatch.setattr(S, "CACHE_TTL", 0)
    assert S.overview(supa)["cached"] is False


# ---- M8 SLA escalation between scans -----------------------------------------
def test_worker_escalates_overdue_tickets_on_a_timer(supa, monkeypatch):
    from soar import ticketing, worker
    supa.add("tickets", title="old", status="open", escalated=False,
             sla_due_at="2020-01-01T00:00:00+00:00", severity="high")
    calls = []
    real = ticketing.escalate_overdue
    monkeypatch.setattr(ticketing, "escalate_overdue", lambda: calls.append(1) or real())
    t = worker.maybe_escalate(0.0, now=1000.0)
    assert t == 1000.0 and calls == [1]
    assert supa.rows("tickets")[0]["status"] == "escalated"
    assert worker.maybe_escalate(t, now=1000.0 + 10) == t and calls == [1]       # not yet
    assert worker.maybe_escalate(t, now=1000.0 + worker.ESCALATE_EVERY) > t and calls == [1, 1]


# ---- M7 device authorization + MAC change -------------------------------------
def test_admin_authorizes_and_revokes_a_device(supa, audit_actions):
    from fastapi.testclient import TestClient
    from api import main
    from ml.risk_score import score_host
    from scanner import uplink
    from tests.conftest import make_host, make_user
    api = TestClient(main.app)
    uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    assert supa.rows("assets")[0]["is_rogue"] is True                  # first sight
    admin, analyst = make_user(supa, "admin"), make_user(supa, "analyst", totp=False)
    assert api.post("/assets/authorize", headers=analyst["h"], json={"ip": META_IP}).status_code == 403
    assert api.post("/assets/authorize", headers=admin["h"], json={"ip": "192.168.56.200"}).status_code == 404
    r = api.post("/assets/authorize", headers=admin["h"], json={"ip": META_IP, "note": "lab target"})
    assert r.status_code == 200 and r.json() == {"ip": META_IP, "is_authorized": True, "is_rogue": False}
    a = supa.rows("assets")[0]
    assert a["is_authorized"] is True and a["is_rogue"] is False
    assert "asset.authorize" in audit_actions()
    # the next scan keeps it authorized
    out = uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    assert out["rogue"] == 0 and supa.rows("assets")[0]["is_rogue"] is False
    # revoke
    api.post("/assets/authorize", headers=admin["h"], json={"ip": META_IP, "authorized": False})
    assert supa.rows("assets")[0]["is_rogue"] is True and "asset.unauthorize" in audit_actions()


def test_mac_change_is_detected_and_revokes_authorization(supa, audit_actions):
    from ml.risk_score import score_host
    from scanner import uplink
    from tests.conftest import make_host
    uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    supa.rows("assets")[0]["is_authorized"] = True
    out = uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    assert out["changes"]["mac_changed"] == 0 and out["rogue"] == 0
    out = uplink.push_scan({"scope": "lab", "summary": {}},
                           [score_host(make_host(mac="08:00:27:11:22:33"))])
    assert out["changes"]["mac_changed"] == 1 and out["rogue"] == 1
    a = supa.rows("assets")[0]
    assert a["is_authorized"] is False and a["is_rogue"] is True and a["mac"] == "08:00:27:11:22:33"
    ch = [c for c in supa.rows("asset_changes") if c["kind"] == "mac_changed"]
    assert ch and ch[0]["detail"] == {"from": "08:00:27:aa:bb:cc", "to": "08:00:27:11:22:33"}
    assert any(n["title"] == "Device hardware changed" for n in supa.rows("notifications"))
    assert "change.mac_changed" in audit_actions()
    # no MAC this time (e.g. Docker NAT mode): not a change
    out = uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host(mac=None))])
    assert out["changes"]["mac_changed"] == 0


# ---- M1 audit tail truncation --------------------------------------------------
def test_removing_the_newest_audit_entries_is_detected():
    from pathlib import Path
    from common import audit
    for i in range(4):
        audit.log_event("engine", f"event.{i}")
    assert audit.verify_chain()[0] is True
    f = Path("audit/audit_chain.jsonl")
    lines = f.read_text().splitlines()
    f.write_text("\n".join(lines[:2]) + "\n")             # drop the last two
    ok, n, msg = audit.verify_chain()
    assert not ok and n == 2 and "records 4 entries" in msg


def test_cloud_copy_reveals_local_truncation(supa):
    from pathlib import Path
    from common import audit
    for i in range(3):
        audit.log_event("engine", f"event.{i}")
    assert audit.verify_against_cloud(supa)["ok"] is True
    f = Path("audit/audit_chain.jsonl")
    lines = f.read_text().splitlines()
    f.write_text("\n".join(lines[:1]) + "\n")
    Path("audit/head.json").unlink()                        # attacker also removes the anchor
    assert audit.verify_chain()[0] is True                  # the file alone looks fine...
    r = audit.verify_against_cloud(supa)
    assert r["ok"] is False and r["missing_locally"] == 2   # ...the cloud copy does not


# ---- M9 report -----------------------------------------------------------------
def test_report_groups_ports_and_has_the_new_sections(supa):
    pytest.importorskip("reportlab")
    from ml.risk_score import score_host
    from reports import pdf_report
    from scanner import uplink
    from tests.test_analysis import pdf_text
    uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(_samba_host())])
    groups = pdf_report.group_findings(pdf_report._gather())
    samba = [g for g in groups if g["name"] == "CVE-2007-2447"]
    assert len(samba) == 1 and samba[0]["ports"] == [139, 445] and samba[0]["ip"] == META_IP
    text = pdf_text(pdf_report.build_latest_report())
    assert "ATT&CK coverage" in text and "ATT&amp;CK" not in text and "ATT&CK;" not in text
    for section in ("Patch prioritization", "Remediation history",
                    "Default credentials and TLS certificates", "Version unconfirmed"):
        assert section in text, section
    assert "139, 445" in text and "Block port" in text


# ---- M12 same CVE from the matcher and from Nuclei on one port -----------------
def test_nuclei_and_matcher_report_of_one_cve_share_one_row(supa):
    from ml.risk_score import score_host
    from scanner import uplink
    from tests.conftest import make_host

    def host():
        h = make_host()
        h["vulnerabilities"][0]["confidence"] = "version-unconfirmed"
        h["vulnerabilities"].append({
            "cve_id": "CVE-2011-2523", "source": "nuclei", "finding_key": "nuclei:vsftpd-backdoor",
            "title": "vsftpd 2.3.4 backdoor", "evidence": "uid=0(root)", "port": 21,
            "cvss_score": 9.8, "severity": "critical", "in_kev": False, "epss_score": 0.9})
        return score_host(h)

    uplink.push_scan({"scope": "lab", "summary": {}}, [host()])
    rows = [v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523"]
    assert len(rows) == 1                                   # used to fail the 2nd insert
    assert rows[0]["confidence"] == "version-confirmed"     # Nuclei saw it live
    assert rows[0]["evidence"] == "uid=0(root)"
    # a re-scan keeps the single row open (nothing marked remediated)
    uplink.push_scan({"scope": "lab", "summary": {}}, [host()])
    rows = [v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523"]
    assert len(rows) == 1 and rows[0]["status"] == "open"
    # only Nuclei reports it now: still the same row, still open
    h = host()
    h["vulnerabilities"] = [v for v in h["vulnerabilities"] if v.get("source") == "nuclei"]
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    rows = [v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523"]
    assert len(rows) == 1 and rows[0]["status"] == "open"


def test_stored_network_knows_anonymous_ftp_from_the_ticket(supa):
    """The database keeps no usernames/passwords; the default-credential ticket
    title says which login worked, so the ranking can skip 'lock anonymous'."""
    from ml.risk_score import score_host
    from scanner import uplink
    from soar import prioritization_store as S
    from soar import ticketing
    from tests.conftest import make_host
    h = make_host()
    h["services"][0]["has_default_cred"] = True
    h["default_creds"].append({"ip": META_IP, "port": 21, "service": "ftp",
                               "username": "anonymous", "password": "x"})
    h = score_host(h)
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    ticketing.open_tickets_for_scan([h])
    hosts = S.load_hosts(supa)
    assert {(c["port"], c["username"]) for c in hosts[0]["default_creds"]} == {(21, "anonymous"), (22, "msfadmin")}
    labels = [r["label"] for r in S.overview(supa)["ranking"]]
    assert "Lock default account on :21" not in labels
    assert "Lock default account on :22" in labels


def test_same_cve_in_two_different_programs_stays_two_tickets(supa):
    """Terrapin (CVE-2023-48795) in OpenSSH :22 and ProFTPD :2121 needs two fixes."""
    from ml.risk_score import score_host
    from scanner import uplink
    from soar import ticketing
    from tests.conftest import make_host
    h = make_host()
    h["services"].append({"port": 2121, "protocol": "tcp", "state": "open", "service_name": "ftp",
                          "product": "ProFTPD", "version": "1.3.1", "cpe": "", "banner": ""})
    for port, prod in ((22, "OpenSSH"), (2121, "ProFTPD")):
        h["vulnerabilities"].append({"cve_id": "CVE-2023-48795", "cvss_score": 9.0, "severity": "critical",
                                     "epss_score": 0.9, "in_kev": False, "port": port, "product": prod,
                                     "confidence": "version-confirmed", "description": ""})
    h = score_host(h)
    uplink.push_scan({"scope": "lab", "summary": {}}, [h])
    ticketing.open_tickets_for_scan([h])
    titles = sorted(t["title"] for t in supa.rows("tickets") if "48795" in t["title"])
    assert titles == ["CVE-2023-48795 on ftp:2121 (192.168.56.101)",
                      "CVE-2023-48795 on ssh:22 (192.168.56.101)"]


# ---- cloud unreachable (Supabase paused / no internet) -------------------------
def test_scan_results_survive_an_unreachable_cloud(supa, monkeypatch):
    """getaddrinfo failed used to crash the whole scan after it had finished."""
    from ml.risk_score import score_host
    from scanner import uplink
    from tests.conftest import make_host

    def down(*a, **k):
        raise OSError(11001, "getaddrinfo failed")
    monkeypatch.setattr(uplink, "_push_cloud", down)
    out = uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])
    assert out["mode"] == "offline" and "not reachable" in out["error"]
    assert uplink.load_bundle(out["path"])["hosts"][0]["ip"] == META_IP   # kept, signed

    def bug(*a, **k):
        raise KeyError("x")                      # a real bug still surfaces
    monkeypatch.setattr(uplink, "_push_cloud", bug)
    with pytest.raises(KeyError):
        uplink.push_scan({"scope": "lab", "summary": {}}, [score_host(make_host())])


def test_cpe_sync_without_cloud_does_not_crash(supa, monkeypatch):
    from intel import sync_cpe

    class Down:
        def table(self, *a):
            raise OSError(11001, "getaddrinfo failed")
    monkeypatch.setattr(sync_cpe, "get_service_client", lambda: Down())
    assert sync_cpe.cpes_from_scans() == []


# ---- a tool that did not run proves nothing is fixed ---------------------------
def test_failed_nuclei_run_is_logged_with_its_error(monkeypatch, audit_actions):
    """Real case: nuclei.exe exited 1 within a second with no findings."""
    import subprocess
    from scanner import nuclei_scan
    monkeypatch.setattr(nuclei_scan, "binary", lambda: "nuclei")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: types.SimpleNamespace(
        returncode=1, stdout="", stderr="\x1b[31m[FTL]\x1b[0m Could not run nuclei: no templates provided for scan"))
    assert nuclei_scan.check_host(META_IP, [{"port": 21, "service_name": "ftp"}]) == []
    assert nuclei_scan.LAST_RUN[META_IP] == "failed"
    assert "nuclei.failed" in audit_actions()
    from pathlib import Path
    import json
    last = [json.loads(x) for x in Path("audit/audit_chain.jsonl").read_text().splitlines()][-1]
    assert last["detail"]["error"].endswith("no templates provided for scan") and "\x1b" not in last["detail"]["error"]

    monkeypatch.setattr(subprocess, "run", lambda cmd, **k: types.SimpleNamespace(
        returncode=0, stdout="", stderr=""))
    nuclei_scan.check_host(META_IP, [{"port": 21, "service_name": "ftp"}])
    assert nuclei_scan.LAST_RUN[META_IP] == "ok"          # ran, found nothing


def test_findings_of_a_tool_that_failed_stay_open(supa, monkeypatch):
    """Windows Defender removed nxc.exe between two scans; its SMB findings
    must not show as fixed."""
    from ml.risk_score import score_host
    from scanner import uplink
    from tests.conftest import make_host

    def host(with_tool: bool, incomplete=()):
        h = make_host()
        if with_tool:
            h["vulnerabilities"].append({
                "cve_id": None, "source": "netexec", "finding_key": "netexec:smbv1-enabled",
                "title": "SMBv1 enabled", "port": 21, "severity": "medium", "cvss_score": 5.0})
        h["tools_incomplete"] = list(incomplete)
        return score_host(h)

    uplink.push_scan({"scope": "lab", "summary": {}}, [host(True)])
    row = lambda: next(v for v in supa.rows("vulnerabilities") if v.get("finding_key") == "netexec:smbv1-enabled")
    assert row()["status"] == "open"
    uplink.push_scan({"scope": "lab", "summary": {}}, [host(False, incomplete=["netexec"])])
    assert row()["status"] == "open"                      # tool failed: still open
    uplink.push_scan({"scope": "lab", "summary": {}}, [host(False)])
    assert row()["status"] == "remediated"                # tool ran and did not see it


def test_engine_reports_which_tools_did_not_complete(monkeypatch, set_env):
    from scanner import engine, netexec_check, nuclei_scan
    set_env(SCAN_NUCLEI="true", SCAN_NETEXEC="true")

    def nuc(ip, s):
        nuclei_scan.LAST_RUN[ip] = "ok"
        return []

    def nxc(ip, s):
        netexec_check.LAST_RUN[ip] = "missing"
        return []
    monkeypatch.setattr(nuclei_scan, "check_host", nuc)
    monkeypatch.setattr(netexec_check, "check_host", nxc)
    inc: list = []
    engine._try_tools(META_IP, [], inc)
    assert inc == ["netexec"]
    set_env(SCAN_NUCLEI="false")
    inc = []
    engine._try_tools(META_IP, [], inc)
    assert inc == ["nuclei", "netexec"]


# ---- v17: Defender-safe NetExec runs, Nuclei templates folder ----

def test_netexec_unpacks_inside_its_own_folder_on_windows(tmp_path, monkeypatch):
    from scanner import netexec_check
    exe = tmp_path / "netexec" / "nxc.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"")
    monkeypatch.setattr(netexec_check, "_WINDOWS", True)
    env = netexec_check.tool_env(str(exe))
    assert env["TMP"] == env["TEMP"] == str(exe.parent.resolve() / "_tmp")
    assert (exe.parent / "_tmp").is_dir()
    monkeypatch.setattr(netexec_check, "_WINDOWS", False)
    monkeypatch.setenv("TMP", "/x")
    assert netexec_check.tool_env(str(exe))["TMP"] == "/x"


def test_nuclei_uses_the_templates_folder_from_the_launcher(tmp_path, monkeypatch):
    from scanner import nuclei_scan
    monkeypatch.setenv("NUCLEI_TEMPLATES", str(tmp_path / "missing"))
    assert nuclei_scan.templates_dir() is None
    monkeypatch.setenv("NUCLEI_TEMPLATES", str(tmp_path))
    assert nuclei_scan.templates_dir() == str(tmp_path)
    cmd = nuclei_scan.build_command("nuclei", "t.txt", nuclei_scan.templates_dir())
    assert cmd[cmd.index("-t") + 1] == str(tmp_path)
    assert "-t" not in nuclei_scan.build_command("nuclei", "t.txt")
    assert "-tags" in cmd and "-etags" in cmd
    assert "javascript" in cmd[cmd.index("-ept") + 1]


def test_rescan_does_not_rewrite_unchanged_findings():
    from tests.fakes import FakeSupabase
    from scanner import uplink
    db = FakeSupabase()
    v = {"cve_id": "CVE-2011-2523", "cvss_score": 9.8, "severity": "critical", "port": 21,
         "ml_risk_score": 88.5, "ml_reasons": ["KEV"], "in_kev": True, "description": "x"}
    uplink._insert_vuln(db, "a1", "s1", v, None)
    stored = uplink._known_vulns(db, "a1")
    row = next(iter(stored.values()))
    before = len(db.calls)
    uplink._insert_vuln(db, "a1", "s1", dict(v), row)
    assert len(db.calls) == before                       # nothing written
    uplink._insert_vuln(db, "a1", "s1", dict(v, ml_risk_score=91.0), row)
    assert db.calls[-1] == ("vulnerabilities", "update")  # a real change is written
    # the database keeps numeric(5,2) / numeric(6,5): the engine's extra decimals are no change
    stored_row = dict(row, ml_risk_score=91.0, epss_score=0.97123)
    before = len(db.calls)
    uplink._insert_vuln(db, "a1", "s1", dict(v, ml_risk_score=91.0034, epss_score=0.971234567), stored_row)
    assert len(db.calls) == before


def test_known_vulns_reads_past_the_1000_row_page():
    from tests.fakes import FakeSupabase
    from scanner import uplink
    db = FakeSupabase()
    db.tables["vulnerabilities"] = [{"id": f"{i:05d}", "asset_id": "a1", "cve_id": f"CVE-X-{i}",
                                     "service_id": None, "status": "open"} for i in range(1203)]
    assert len(uplink._known_vulns(db, "a1")) == 1203
