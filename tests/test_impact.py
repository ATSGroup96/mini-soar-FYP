"""'What an attacker can do' (intel/impact.py) and the proof of a CVE match
(intel/match.evidence), from the match to the stored row."""
import pytest

from intel import db_init, match, sync_nvd
from intel.impact import cve_impact, first_sentence, impact
from ml.finding_map import to_vuln
from scanner import uplink
from tests.test_intel import nvd_item
from tests.test_uplink import push, scored

NET_NOLOGIN = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


# ---- CVE text rules: the real descriptions of the lab's top findings ----------------
@pytest.mark.parametrize("desc,vector,line", [
    ("named in ISC BIND 9.x before 9.9.7-P2 allows remote attackers to cause a denial of "
     "service (REQUIRE assertion failure and daemon exit) via TKEY queries.",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
     "Crash or freeze the service from the network, without a login"),
    ("vsftpd 2.3.4 downloaded between 20110630 and 20110703 contains a backdoor which "
     "opens a shell on port 6200/tcp.", NET_NOLOGIN,
     "Open a hidden backdoor into the machine from the network, without a login"),
    ("Samba since version 3.5.0 ... is vulnerable to remote code execution vulnerability",
     NET_NOLOGIN, "Run their own code on the machine from the network, without a login"),
    ("sshd in OpenSSH ... lacks a workaround for a password authentication bypass",
     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "Get past the login from the network"),
    ("allows man-in-the-middle attackers to insert data into HTTPS sessions", NET_NOLOGIN,
     "Tamper with traffic between users and the service"),
    ("SQL injection in the login form", "AV:N/AC:L/Au:S/C:P/I:P/A:P",     # a CVSS v2 vector
     "Read or change the database (SQL injection) from the network, after logging in"),
    ("allows local users to gain root privileges", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
     "Gain higher rights on the machine with access to the machine itself, after logging in"),
])
def test_text_rules(desc, vector, line):
    assert cve_impact(desc, vector) == line


@pytest.mark.parametrize("vector,line", [
    (NET_NOLOGIN, "Take full control of the service from the network, without a login"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "Crash the service from the network, without a login"),
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Read some private information from the local network, without a login"),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", "Read some private information, change some data or slow down the service from the network, without a login"),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N", "Read private information or change data from the network, after logging in"),
])
def test_vector_rule_when_no_text_rule_fits(vector, line):
    assert cve_impact("Unspecified vulnerability in the Server component.", vector) == line


def test_first_sentence_when_nothing_else_fits():
    assert cve_impact("Something odd. More text.", "") == "Something odd."
    assert cve_impact("", "") == ""
    long = "word " * 60
    s = first_sentence(long)
    assert len(s) <= 124 and s.endswith(" ...")


# ---- tool findings ---------------------------------------------------------------------
def test_netexec_lines():
    assert impact({"source": "netexec", "finding_key": "netexec:smb-anonymous-share-write"}) == \
        "Change or plant files without a password"
    assert impact({"source": "netexec", "finding_key": "netexec:new-check",
                   "description": "A new check. Details."}) == "A new check."


def test_nuclei_lines():
    assert impact({"source": "nuclei", "tags": ["postgres", "default-login"]}) == \
        "Log in with a factory password"
    assert impact({"source": "nuclei", "tags": ["panel"]}) == "Reach an admin page from the network"
    assert impact({"source": "nuclei", "cve_id": "CVE-2011-2523", "tags": ["cve"],
                   "description": "contains a backdoor", "cvss_vector": NET_NOLOGIN}) == \
        "Open a hidden backdoor into the machine from the network, without a login"
    assert impact({"source": "nuclei", "tags": [], "title": "Odd thing"}) == "Odd thing"


def test_every_netexec_check_has_a_line():
    from ml.finding_map import NETEXEC_CHECKS
    from intel.impact import NETEXEC_IMPACT
    assert set(NETEXEC_CHECKS) == set(NETEXEC_IMPACT)


def test_tool_findings_carry_the_line():
    v = to_vuln({"source": "nuclei", "finding_key": "nuclei:postgres-default-logins",
                 "title": "PostgreSQL empty password", "severity": "critical", "port": 5432,
                 "tags": ["postgres", "default-login"], "default_login": True})
    assert v["impact"] == "Log in with a factory password"


# ---- the version matcher ------------------------------------------------------------
@pytest.fixture
def intel_db():
    db_init.init_db()
    from common.db import get_intel_db
    conn = get_intel_db()
    sync_nvd._store(conn, [
        nvd_item("CVE-2011-2523", 9.8, "cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*"),
        nvd_item("CVE-2008-0166", 7.5, "cpe:2.3:a:openbsd:openssh:4.7:p1:*:*:*:*:*:*")])
    conn.commit()
    conn.close()


def test_cve_match_has_line_and_proof(intel_db):
    host = {"services": [{"port": 21, "protocol": "tcp", "service_name": "ftp",
                          "product": "vsftpd", "version": "2.3.4",
                          "cpe": "cpe:/a:vsftpd:vsftpd:2.3.4"}]}
    v = match.match_host(host)[0]
    assert v["cve_id"] == "CVE-2011-2523" and v["impact"]
    assert v["evidence"].splitlines() == [
        "Nmap saw: 21/tcp open ftp vsftpd 2.3.4",
        "Version 2.3.4 is inside the range that NVD lists for CVE-2011-2523.",
        "CPE: cpe:/a:vsftpd:vsftpd:2.3.4"]


def test_proof_of_an_unconfirmed_match_says_so():
    m = match.VulnMatch("CVE-1", 5.0, "", "medium", None, None, False, None, "", 445,
                        "samba", "3.X - 4.X", confidence="version-unconfirmed")
    e = match.evidence({"port": 445, "service_name": "netbios-ssn", "product": "Samba smbd",
                        "version": "3.X - 4.X"}, m)
    assert e.startswith("Nmap saw: 445/tcp open netbios-ssn Samba smbd 3.X - 4.X\n")
    assert "could not be confirmed" in e and "Check the machine" in e
    m.version = ""
    assert "did not report a version" in match.evidence({"port": 3632}, m)


# ---- stored -----------------------------------------------------------------------
def test_line_and_proof_are_stored(supa):
    h = scored()
    h["vulnerabilities"][0].update(impact="Open a hidden backdoor", evidence="Nmap saw: 21/tcp")
    push(supa, h)
    row = next(v for v in supa.rows("vulnerabilities") if v["cve_id"] == "CVE-2011-2523")
    assert row["impact"] == "Open a hidden backdoor" and row["evidence"] == "Nmap saw: 21/tcp"


def test_older_database_without_the_column_still_saves_everything_in_bulk(supa):
    uplink._COLUMNS.clear()
    supa.missing_columns["vulnerabilities"] = {"impact"}
    h = scored()
    h["vulnerabilities"][0]["impact"] = "Open a hidden backdoor"
    push(supa, h)
    rows = supa.rows("vulnerabilities")
    assert {v["cve_id"] for v in rows} == {"CVE-2011-2523", "CVE-2008-0166"}
    assert all("impact" not in v for v in rows)
    assert all(v.get("source") == "cve" for v in rows)        # migration 006 columns kept
    assert ("vulnerabilities", "insert", 2) in supa.bulk_calls  # still one bulk request
    uplink._COLUMNS.clear()


def test_schema_and_migration_add_the_column():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "supabase"
    line = "alter table public.vulnerabilities add column if not exists impact text;"
    assert line in (root / "schema.sql").read_text(encoding="utf-8")
    assert line in (root / "migrations" / "008_finding_impact.sql").read_text(encoding="utf-8")
