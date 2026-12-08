"""
Build the real ML dataset (compiled from public sources, no synthetic values).

For each snapshot date S (EPSS of that day, table intel.epss_history):
  rows  = CVEs published from 2016 to before S that EPSS scored on S and that have
          a CVSS score, minus NVD-rejected CVEs and CVEs already in CISA KEV before S
  label = 1 if CISA added the CVE to KEV in [S, end), else 0; end = S + 12 months,
          except the test snapshot 2026-03-01: end = 2026-11-01 (8 months, newest full data)
  split = train (2022, 2023, 2024) / val (2025) / test (2026)
Round 1 (train 2022-2023, val 2024, test 2025) is kept in docs/ml/*_round1.*

Sources: NVD (CVSS, vector, CWE, publish date), FIRST EPSS (score + percentile on S),
CISA KEV (dateAdded -> label). Every value can be checked on the official sites.

Output: data/ml/dataset.csv (large, not in git) + docs/ml/dataset_card.md
Run:    python -m ml.real_dataset
"""
from __future__ import annotations

import csv
from datetime import date, datetime, timezone
from pathlib import Path

from common.db import get_intel_db

SNAPSHOTS = {"2022-03-01": "train", "2023-03-01": "train", "2024-03-01": "train",
             "2025-03-01": "val", "2026-03-01": "test"}
# label window end when it is not S + 12 months (12 months after 2026-03-01 are not over yet)
LABEL_END = {"2026-03-01": "2026-11-01"}

# NVD started CVSS v3 in Dec 2015. Today almost only the KEV-listed older CVEs have a v3
# score (audit in the dataset card), so "old CVE with v3" would tell the label: keep 2016+.
MIN_PUBLISHED = "2016-01-01"

OUT_CSV = Path("data/ml/dataset.csv")
OUT_CARD = Path("docs/ml/dataset_card.md")

_VECTOR_KEYS = ("cvss_v2", "av_network", "av_adjacent", "av_local", "ac_low",
                "pr_none", "pr_low", "ui_none", "scope_changed",
                "conf_high", "integ_high", "avail_high")

COLUMNS = (["snapshot", "split", "cve_id", "label", "published", "age_days",
            "epss", "epss_percentile", "cvss_score"]
           + list(_VECTOR_KEYS) + ["cwe"])

_COUNTS = ("epss_rows", "not_in_nvd", "too_new", "too_old", "rejected", "no_cvss",
           "already_kev", "rows", "positives")


def _rejected(desc) -> bool:
    """NVD marks withdrawn CVEs with these words at the start of the description."""
    d = (desc or "").lstrip()
    return d.startswith("Rejected reason") or d.startswith("** REJECT")


def vector_parts(vec) -> dict:
    """CVSS v3.x or v2 vector -> 0/1 parts (same information, numeric form)."""
    out = {k: 0 for k in _VECTOR_KEYS}
    if not vec:
        return out
    kv = dict(p.split(":", 1) for p in vec.split("/") if ":" in p)
    v2 = not vec.startswith("CVSS:3")
    out["cvss_v2"] = int(v2)
    out["av_network"] = int(kv.get("AV") == "N")
    out["av_adjacent"] = int(kv.get("AV") == "A")
    out["av_local"] = int(kv.get("AV") == "L")
    out["ac_low"] = int(kv.get("AC") == "L")
    pr = kv.get("Au") if v2 else kv.get("PR")       # v2 "Authentication", v3 "Privileges Required"
    out["pr_none"] = int(pr == "N")
    out["pr_low"] = int(pr in ("L", "S"))           # v3 Low / v2 Single
    out["ui_none"] = int(kv.get("UI") == "N")       # v2 has no UI part -> 0 (cvss_v2 flag tells)
    out["scope_changed"] = int(kv.get("S") == "C")
    high = "C" if v2 else "H"                        # v2 "Complete" / v3 "High"
    out["conf_high"] = int(kv.get("C") == high)
    out["integ_high"] = int(kv.get("I") == high)
    out["avail_high"] = int(kv.get("A") == high)
    return out


def _year_later(s: str) -> str:
    d = date.fromisoformat(s)
    return d.replace(year=d.year + 1).isoformat()


def label_end(snap: str) -> str:
    return LABEL_END.get(snap) or _year_later(snap)


def build_snapshot(conn, snap: str, split: str, end: str | None = None):
    """Rows + counts for one snapshot date (label window [snap, end))."""
    end = end or label_end(snap)
    st = {k: 0 for k in _COUNTS}
    st.update(snapshot=snap, split=split, label_end=end)
    st["epss_rows"] = conn.execute(
        "select count(*) from epss_history where snapshot=?", (snap,)).fetchone()[0]
    q = """select v.cve_id, v.cvss_score, v.cvss_vector, v.cwe, v.published,
                  v.description, h.epss, h.percentile, k.date_added
           from epss_history h
           join cves v     on v.cve_id = h.cve_id
           left join kev k on k.cve_id = h.cve_id
           where h.snapshot = ?
           order by h.cve_id"""
    rows, joined = [], 0
    snap_day = date.fromisoformat(snap)
    for r in conn.execute(q, (snap,)):
        joined += 1
        pub = (r["published"] or "")[:10]
        if not pub or pub >= snap:                   # not public yet on S
            st["too_new"] += 1
            continue
        if pub < MIN_PUBLISHED:                      # before CVSS v3 era (leak, see top)
            st["too_old"] += 1
            continue
        if _rejected(r["description"]):
            st["rejected"] += 1
            continue
        if r["cvss_score"] is None:                  # no score: KEV ones were scored first (leak)
            st["no_cvss"] += 1
            continue
        added = r["date_added"]
        if added and added < snap:                   # answer already known on S
            st["already_kev"] += 1
            continue
        label = int(bool(added) and snap <= added < end)
        row = {"snapshot": snap, "split": split, "cve_id": r["cve_id"], "label": label,
               "published": pub,
               "age_days": (snap_day - date.fromisoformat(pub)).days,
               "epss": r["epss"], "epss_percentile": r["percentile"],
               "cvss_score": r["cvss_score"],
               "cwe": r["cwe"] or ""}
        row.update(vector_parts(r["cvss_vector"]))
        rows.append(row)
        st["positives"] += label
    st["audit"] = _audit(rows)
    st["not_in_nvd"] = st["epss_rows"] - joined
    st["rows"] = len(rows)
    return rows, st


def _audit(rows) -> dict:
    """Leakage audit: positives and negatives should look alike in how NVD filled them in."""
    out = {}
    for lab in (1, 0):
        part = [r for r in rows if r["label"] == lab]
        n = len(part) or 1
        out[lab] = {"n": len(part),
                    "v3": sum(1 for r in part if not r["cvss_v2"]) / n,
                    "cwe": sum(1 for r in part if r["cwe"] and not r["cwe"].startswith("NVD-CWE")) / n,
                    "cvss": sum(r["cvss_score"] for r in part) / n}
    return out


def _old_v3_check(conn) -> dict:
    """Why 2016: share of pre-2016 CVEs with a CVSS v3 vector, in KEV vs not in KEV."""
    q = """select (k.cve_id is not null) in_kev, count(*) n,
                  avg(v.cvss_vector like 'CVSS:3%') v3
           from cves v left join kev k on k.cve_id = v.cve_id
           where substr(v.published, 1, 10) < ? group by in_kev"""
    return {r["in_kev"]: (r["n"], r["v3"] or 0.0) for r in conn.execute(q, (MIN_PUBLISHED,))}


def build(out_csv: Path = OUT_CSV, card: Path = OUT_CARD,
          snapshots: dict | None = None) -> list[dict]:
    snapshots = snapshots or SNAPSHOTS
    conn = get_intel_db()
    try:
        missing = [s for s in snapshots if not conn.execute(
            "select 1 from epss_history where snapshot=? limit 1", (s,)).fetchone()]
        if missing:
            raise RuntimeError(f"No EPSS snapshot for {missing}: run "
                               "python -m intel.sync_epss --date <dates>")
        last_end = max(label_end(s) for s in snapshots)
        kev = conn.execute("select last_sync from meta where feed='kev'").fetchone()
        kev_last = (kev[0] if kev else "") or ""
        if kev_last[:10] < last_end:
            raise RuntimeError(f"KEV data too old for the label window (needs {last_end}, "
                               f"have {kev_last[:10] or 'none'}): run python -m intel.sync_kev")
        nvd = conn.execute("select last_sync from meta where feed='nvd'").fetchone()
        nvd_last = (nvd[0] if nvd else "") or ""
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        stats = []
        with open(out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=COLUMNS)
            w.writeheader()
            for snap, split in snapshots.items():
                rows, st = build_snapshot(conn, snap, split)
                w.writerows(rows)
                stats.append(st)
                print(f"  {snap} ({split}): {st['rows']} rows, {st['positives']} positives")
        old_v3 = _old_v3_check(conn)
    finally:
        conn.close()
    _write_card(card, stats, kev_last, nvd_last, out_csv, old_v3)
    return stats


def _write_card(card: Path, stats: list[dict], kev_last: str, nvd_last: str,
                out_csv: Path, old_v3: dict) -> None:
    card.parent.mkdir(parents=True, exist_ok=True)
    total = sum(s["rows"] for s in stats)
    pos = sum(s["positives"] for s in stats)
    lines = [
        "# Dataset card: Mini-SOAR exploitation model",
        "",
        f"Built: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} "
        "by `python -m ml.real_dataset`",
        f"File: `{out_csv.as_posix()}` (not in git: large and rebuilt from the sources)",
        "",
        "## Sources (all public, no synthetic values)",
        f"- **NVD** (CVSS score + vector, CWE, publish date). Last sync: {nvd_last[:10] or 'unknown'}",
        "- **FIRST EPSS** score + official percentile on each snapshot date (table `epss_history`)",
        f"- **CISA KEV** `dateAdded` -> label. Last sync: {kev_last[:10] or 'unknown'}",
        "",
        "## Label",
        "For snapshot date S: **1** if CISA added the CVE to KEV on or after S and before the end "
        "of the label window, else **0**. The window is 12 months, except for the test snapshot "
        "2026-03-01: 8 months (to 2026-11-01), because 12 months after it are not over yet.",
        "",
        "## Rows per snapshot",
        "| Snapshot | Split | Label window | EPSS rows | Not in NVD | Not public yet | "
        "Before 2016 | Rejected | No CVSS | Already in KEV | **Rows** | **Positives** | Positive % |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for s in stats:
        rate = 100 * s["positives"] / s["rows"] if s["rows"] else 0.0
        lines.append(f"| {s['snapshot']} | {s['split']} | to {s['label_end']} | {s['epss_rows']:,} | "
                     f"{s['not_in_nvd']:,} | {s['too_new']:,} | {s['too_old']:,} | {s['rejected']:,} | "
                     f"{s['no_cvss']:,} | {s['already_kev']:,} | **{s['rows']:,}** | **{s['positives']:,}** | {rate:.3f}% |")
    lines += [
        f"| **Total** | | | | | | | | | | **{total:,}** | **{pos:,}** | "
        f"{(100 * pos / total if total else 0):.3f}% |",
        "",
        "## Columns",
        "- `snapshot`, `split`, `cve_id`, `label`, `published`",
        "- `age_days`: days from publish date to S",
        "- `epss`, `epss_percentile`: EPSS on S (the model uses the percentile)",
        "- `cvss_score`: CVSS base score from NVD (v3.x; v2 only for the few without v3)",
        "- CVSS vector parts as 0/1: `cvss_v2`, `av_network`, `av_adjacent`, `av_local`, `ac_low`, "
        "`pr_none`, `pr_low`, `ui_none`, `scope_changed`, `conf_high`, `integ_high`, `avail_high`",
        "- `cwe`: weakness type from NVD (empty when none)",
        "",
        "## Design choices",
        "- Snapshots on 1 March (EPSS v2 from Feb 2022 scores every CVE; each date is before an "
        "EPSS model switch). Round 2: train 2022 + 2023 + 2024, validation 2025, test 2026 "
        "(never seen before the final run).",
        "- Round 1 (train 2022 + 2023, validation 2024, test 2025) is kept in "
        "`docs/ml/results_round1.md` and `docs/ml/dataset_card_round1.md`.",
        "- Removed: CVEs not in NVD, not public yet on S, NVD-rejected, already in KEV before S.",
        "- Removed: CVEs published before 2016 and CVEs without a CVSS score (both leak the "
        "label, see the audit below).",
        "",
        "## Leakage audit",
        "Why 2016: share of CVEs published before 2016 that have a CVSS v3 vector today.",
        "",
        "| Pre-2016 CVEs | Count | With CVSS v3 |",
        "|---|---|---|",
    ]
    for key, name in ((1, "In KEV"), (0, "Not in KEV")):
        n, v3 = old_v3.get(key, (0, 0.0))
        lines.append(f"| {name} | {n:,} | {100 * v3:.1f}% |")
    lines += [
        "",
        "Before 2016 NVD scored CVEs in CVSS v2; today almost only the KEV-listed old CVEs also "
        "have v3, so \"old CVE with v3\" would tell the label. These rows are left out.",
        "",
        "In the kept rows, positives and negatives should look alike in how NVD filled them in:",
        "",
        "| Snapshot | Label | Rows | With CVSS v3 | With a real CWE | Mean CVSS |",
        "|---|---|---|---|---|---|",
    ]
    for s in stats:
        for lab in (1, 0):
            a = s["audit"][lab]
            lines.append(f"| {s['snapshot']} | {lab} | {a['n']:,} | {100 * a['v3']:.1f}% | "
                         f"{100 * a['cwe']:.1f}% | {a['cvss']:.2f} |")
    lines += [
        "",
        "## Limitations",
        "1. CVSS and CWE are today's NVD values; NVD sometimes changes them after S (small leak).",
        "2. KEV lists exploitation that CISA confirmed; label 0 does not mean \"never exploited\".",
        "3. EPSS model versions differ between snapshots (v2 in 2022-2023, v3 in 2024-2025, "
        "v4 in 2026); the percentile is used.",
        "4. Positives are rare (see Positive %), so PR-AUC is reported next to simple baselines.",
        "5. CVEs published before 2016 are not in the data: for them the model works outside "
        "its training range (CVEs in KEV still go to the top by rule).",
        "6. CVSS v2 vectors have no user-interaction part (`ui_none` = 0, `cvss_v2` = 1).",
        "7. The same CVE can appear in several snapshots (e.g. label 0 in 2022 train and 1 in "
        "2025 test). This is normal in a time split: each row only uses what was known on its date.",
        "8. The 2022 positive rate is much higher than in later years (CISA added a backlog of "
        "older CVEs to KEV that year), so the probabilities are calibrated on the validation year.",
        "9. \"Rejected\" is today's NVD status: a CVE rejected after S was a valid CVE on S. "
        "Today every rejected CVE has no CVSS score (so the no-CVSS rule would remove it too) "
        "and none is in KEV, so leaving them out changes no positive.",
        "10. The test window is 8 months while training uses 12 months: ranking is compared "
        "fairly, but probabilities are not exact for the test window.",
        "",
    ]
    card.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    st = build()
    print(f"Dataset: {sum(s['rows'] for s in st)} rows, "
          f"{sum(s['positives'] for s in st)} positives -> {OUT_CSV} + {OUT_CARD}")
