"""
Sync EPSS (Exploit Prediction Scoring System) scores from FIRST.org.

EPSS gives each CVE a probability (0..1) of being exploited in the next 30 days
plus a percentile. Used for prioritization alongside CVSS and KEV.

Feed: https://epss.cyentia.com/epss_scores-current.csv.gz  (public, no key)
Run:  python -m intel.sync_epss
      python -m intel.sync_epss --date 2022-01-01 2023-01-01   (past snapshots -> epss_history)
"""
from __future__ import annotations

import argparse
import bisect
import io
import gzip
import csv
import re
from datetime import datetime

import requests

from common.db import get_intel_db
from .db_init import init_db

EPSS_URLS = ["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
             "https://epss.cyentia.com/epss_scores-current.csv.gz"]


def sync() -> int:
    init_db()
    r = None
    for url in EPSS_URLS:
        try:
            r = requests.get(url, timeout=120)
            r.raise_for_status()
            break
        except Exception as e:
            print(f"  EPSS source failed ({url}): {e}")
            r = None
    if r is None:
        raise RuntimeError("Could not download EPSS data from any source.")
    raw = gzip.decompress(r.content).decode("utf-8", "replace")

    conn = get_intel_db()
    total = 0
    try:
        reader = csv.reader(io.StringIO(raw))
        for row in reader:
            if not row or row[0].startswith("#"):
                continue
            if row[0] == "cve":  # header
                continue
            if len(row) < 3:
                continue
            cve_id, epss, pct = row[0], row[1], row[2]
            try:
                conn.execute(
                    "insert or replace into epss(cve_id,epss,percentile) values(?,?,?)",
                    (cve_id, float(epss), float(pct)))
                total += 1
            except ValueError:
                continue
            if total % 20000 == 0:
                conn.commit()
        conn.commit()
        from datetime import datetime, timezone
        conn.execute("insert or replace into meta(feed,last_sync,rows) values(?,?,?)",
                     ("epss", datetime.now(timezone.utc).isoformat(), total))
        conn.commit()
    finally:
        conn.close()
    print(f"EPSS sync complete: {total} scores.")
    return total


BASES = ["https://epss.empiricalsecurity.com/", "https://epss.cyentia.com/"]


def _parse(raw: str):
    """Return (model_version, [(cve_id, epss, percentile or None)]) from an EPSS csv."""
    model, rows = None, []
    for row in csv.reader(io.StringIO(raw)):
        if not row:
            continue
        if row[0].startswith("#"):                       # e.g. "#model_version:v2023.03.01,score_date:..."
            m = re.search(r"model_version:([^,\s]+)", ",".join(row))
            if m:
                model = m.group(1)
            continue
        if row[0] == "cve" or len(row) < 2:              # header / incomplete line
            continue
        try:
            epss = float(row[1])
            pct = float(row[2]) if len(row) >= 3 and row[2] != "" else None
        except ValueError:
            continue
        rows.append((row[0], epss, pct))
    return model, rows


def _fill_percentile(rows):
    """Old files may have no percentile column: percentile = share of CVEs with score <= this one."""
    if all(p is not None for _, _, p in rows):
        return rows
    scores = sorted(e for _, e, _ in rows)
    n = len(scores)
    return [(c, e, bisect.bisect_right(scores, e) / n) for c, e, _ in rows]


def sync_history(date: str) -> int:
    """Download the EPSS file of one past date into epss_history (live epss table untouched)."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date or ""):
        raise ValueError("date must be YYYY-MM-DD")
    datetime.strptime(date, "%Y-%m-%d")                 # refuses e.g. 2022-13-45
    init_db()
    name = f"epss_scores-{date}.csv.gz"
    raw = None
    for base in BASES:
        try:
            r = requests.get(base + name, timeout=120)
            r.raise_for_status()
            raw = gzip.decompress(r.content).decode("utf-8", "replace")
            break
        except Exception as e:
            print(f"  EPSS source failed ({base + name}): {e}")
    if raw is None:
        raise RuntimeError(f"Could not download EPSS for {date} from any source.")
    model, rows = _parse(raw)
    if not rows:
        raise RuntimeError(f"EPSS file for {date} is empty.")
    rows = _fill_percentile(rows)
    conn = get_intel_db()
    try:
        # only this date's old rows are replaced, in one transaction
        conn.execute("delete from epss_history where snapshot=?", (date,))
        conn.executemany(
            "insert into epss_history(snapshot,cve_id,epss,percentile,model) values(?,?,?,?,?)",
            [(date, c, e, p, model) for c, e, p in rows])
        conn.commit()
    finally:
        conn.close()
    print(f"EPSS {date} ({model}): {len(rows)} scores saved.")
    return len(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Sync EPSS scores (current, or past dates with --date).")
    ap.add_argument("--date", nargs="+", metavar="YYYY-MM-DD",
                    help="past snapshot date(s) -> epss_history table")
    a = ap.parse_args()
    if a.date:
        for d in a.date:
            sync_history(d)
    else:
        sync()
