"""Real ML dataset builder: labels from KEV dates, exclusions, CVSS vector parts."""
import csv
from datetime import date

import pytest

from common.db import get_intel_db
from intel import db_init
from ml import real_dataset as rd

SNAP = {"2022-03-01": "train"}
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _fill(kev_sync="2026-11-30T00:00:00+00:00"):
    db_init.init_db()
    conn = get_intel_db()

    def cve(cid, pub, vec=V3, score=9.8, desc="x", cwe="CWE-787"):
        conn.execute("insert into cves(cve_id,cvss_score,cvss_vector,description,published,cwe)"
                     " values(?,?,?,?,?,?)", (cid, score, vec, desc, pub, cwe))
    cve("CVE-A", "2021-05-01T00:00:00.000")                       # KEV inside window -> 1
    cve("CVE-B", "2021-05-01T00:00:00.000")                       # KEV before S -> removed
    cve("CVE-C", "2021-05-01T00:00:00.000")                       # KEV on window end -> 0
    cve("CVE-D", "2022-06-01T00:00:00.000")                       # published after S -> removed
    cve("CVE-E", "2021-05-01T00:00:00.000", desc="Rejected reason: duplicate")
    cve("CVE-F", "2020-01-01T00:00:00.000", vec=None, score=None, cwe=None)  # no CVSS -> removed
    cve("CVE-G", "2015-06-01T00:00:00.000")                       # before 2016 -> removed
    cve("CVE-H", "2019-01-01T00:00:00.000", cwe="NVD-CWE-noinfo")  # kept, 0, no real CWE
    for c in ("A", "B", "C", "D", "E", "F", "G", "H", "Z"):       # CVE-Z: EPSS only, not in NVD
        conn.execute("insert into epss_history values('2022-03-01',?,0.1,0.5,'v2022.01.01')",
                     ("CVE-" + c,))
    conn.execute("insert into kev(cve_id,date_added) values('CVE-A','2022-06-01')")
    conn.execute("insert into kev(cve_id,date_added) values('CVE-B','2021-11-03')")
    conn.execute("insert into kev(cve_id,date_added) values('CVE-C','2023-03-01')")
    conn.execute("insert into meta values('kev',?,3)", (kev_sync,))
    conn.commit()
    conn.close()


def test_labels_and_exclusions(tmp_path):
    _fill()
    out, card = tmp_path / "d.csv", tmp_path / "card.md"
    (st,) = rd.build(out, card, SNAP)
    assert (st["epss_rows"], st["not_in_nvd"], st["too_new"], st["too_old"], st["rejected"],
            st["no_cvss"], st["already_kev"], st["rows"], st["positives"]) == (9, 1, 1, 1, 1, 1, 1, 3, 1)
    with open(out, encoding="utf-8", newline="") as f:
        rows = {r["cve_id"]: r for r in csv.DictReader(f)}
    assert set(rows) == {"CVE-A", "CVE-C", "CVE-H"}
    assert (rows["CVE-A"]["label"], rows["CVE-C"]["label"], rows["CVE-H"]["label"]) == ("1", "0", "0")
    assert rows["CVE-A"]["age_days"] == str((date(2022, 3, 1) - date(2021, 5, 1)).days)
    assert rows["CVE-A"]["av_network"] == "1" and rows["CVE-A"]["cwe"] == "CWE-787"
    assert "has_cvss" not in rows["CVE-A"]
    # audit: 1 positive (real CWE), 2 negatives (1 of 2 with a real CWE)
    assert st["audit"][1]["n"] == 1 and st["audit"][1]["cwe"] == 1.0
    assert st["audit"][0]["n"] == 2 and st["audit"][0]["cwe"] == 0.5
    text = card.read_text(encoding="utf-8")
    assert "2022-03-01" in text and "Limitations" in text and "CISA KEV" in text
    assert "Leakage audit" in text and "Before 2016" in text


def test_vector_parts_v3_v2_and_empty():
    v3 = rd.vector_parts("CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:C/C:H/I:N/A:H")
    assert (v3["cvss_v2"], v3["av_local"], v3["av_network"], v3["ac_low"], v3["pr_low"],
            v3["pr_none"], v3["ui_none"], v3["scope_changed"], v3["conf_high"],
            v3["integ_high"], v3["avail_high"]) == (0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 1)
    v2 = rd.vector_parts("AV:N/AC:L/Au:N/C:C/I:P/A:N")
    assert (v2["cvss_v2"], v2["av_network"], v2["ac_low"], v2["pr_none"], v2["ui_none"],
            v2["conf_high"], v2["integ_high"], v2["avail_high"]) == (1, 1, 1, 1, 0, 1, 0, 0)
    assert set(rd.vector_parts(None).values()) == {0}


def test_missing_snapshot_is_refused(tmp_path):
    _fill()
    with pytest.raises(RuntimeError, match="No EPSS snapshot"):
        rd.build(tmp_path / "d.csv", tmp_path / "c.md", {"2023-03-01": "train"})


def test_old_kev_data_is_refused(tmp_path):
    _fill(kev_sync="2022-12-01T00:00:00+00:00")
    with pytest.raises(RuntimeError, match="KEV data too old"):
        rd.build(tmp_path / "d.csv", tmp_path / "c.md", SNAP)


def test_label_window_end_override():
    _fill()
    conn = get_intel_db()
    rows, st = rd.build_snapshot(conn, "2022-03-01", "test", end="2022-07-01")
    assert {r["cve_id"]: r["label"] for r in rows}["CVE-A"] == 1      # KEV 2022-06-01: inside
    rows, st = rd.build_snapshot(conn, "2022-03-01", "test", end="2022-05-01")
    assert {r["cve_id"]: r["label"] for r in rows}["CVE-A"] == 0      # outside the short window
    conn.close()
    assert rd.label_end("2026-03-01") == "2026-11-01" and rd.label_end("2024-03-01") == "2025-03-01"
