"""Upload speed: findings and services are written in a few bulk requests,
not one request per row (1000+ findings on Metasploitable took 5-12 minutes),
and stored rows are read page by page (a plain select stops at 1000 rows)."""
from tests.conftest import make_host
from tests.test_uplink import push

N = 1200      # more than one page (1000) and more than two bulk chunks (500)


def many(n=N, port=21):
    return [{"cve_id": f"CVE-2099-{i:05d}", "cvss_score": 5.0, "severity": "medium",
             "epss_score": 0.01, "epss_percentile": 0.1, "in_kev": False, "kev_due_date": None,
             "description": "test", "port": port, "product": "vsftpd", "version": "2.3.4",
             "confidence": "version-confirmed", "ml_risk_score": 40.0}
            for i in range(n)]


def writes(supa, table, op):
    return sum(1 for t, o in supa.calls if (t, o) == (table, op))


def test_many_findings_are_written_in_a_few_requests(supa):
    push(supa, make_host(vulnerabilities=many()))
    assert len(supa.rows("vulnerabilities")) == N
    assert writes(supa, "vulnerabilities", "insert") == 3          # 500 + 500 + 200
    assert writes(supa, "services", "upsert") == 1                 # all ports at once


def test_rescan_updates_in_bulk_and_never_duplicates(supa):
    host = make_host(vulnerabilities=many())
    push(supa, host)
    before = len(supa.calls)
    push(supa, make_host(vulnerabilities=many()))
    assert len(supa.rows("vulnerabilities")) == N                  # every stored row was found
    new_calls = supa.calls[before:]
    assert sum(1 for c in new_calls if c == ("vulnerabilities", "upsert")) == 3
    assert ("vulnerabilities", "insert") not in new_calls


def test_fixed_findings_are_marked_in_a_few_requests(supa):
    push(supa, make_host(vulnerabilities=many()))
    before = len(supa.calls)
    push(supa, make_host(vulnerabilities=many(100)))
    status = [v["status"] for v in supa.rows("vulnerabilities")]
    assert status.count("remediated") == N - 100 and status.count("open") == 100
    updates = sum(1 for c in supa.calls[before:] if c == ("vulnerabilities", "update"))
    assert updates <= 6                                            # 1100 ids / 200 per request


def test_a_failed_bulk_write_falls_back_to_one_by_one(supa):
    supa.fail_bulk.update({"vulnerabilities", "services"})
    push(supa, make_host(vulnerabilities=many(30)))
    assert len(supa.rows("vulnerabilities")) == 30
    assert len(supa.rows("services")) == 4
    assert all(v["service_id"] for v in supa.rows("vulnerabilities"))

