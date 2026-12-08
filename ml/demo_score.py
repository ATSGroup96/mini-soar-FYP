"""
Live check of the exploit model on real CVEs (read-only; for testing and the viva).

For each CVE it shows, from the offline database: CVSS, EPSS, KEV; then the model's
blend score, its band (top 1 %, 1-5 %, ...), the exploit points and the full risk score
with its reasons, for a plain host (no default password, unknown service).

Run:  python -m ml.demo_score                       (a fixed set of well-known CVEs)
      python -m ml.demo_score CVE-2021-44228 CVE-2014-0160
"""
from __future__ import annotations

import sys

import numpy as np

from common.db import get_intel_db
from ml import risk_score
from ml.real_dataset import vector_parts

DEFAULT = ["CVE-2021-44228",   # Log4Shell (KEV)
           "CVE-2014-0160",    # Heartbleed (KEV)
           "CVE-2011-2523",    # vsftpd 2.3.4 backdoor (not on KEV)
           "CVE-2023-48795",   # Terrapin SSH
           "CVE-2008-0166",    # Debian OpenSSL weak keys
           "CVE-2016-6210",    # OpenSSH user enumeration
           "CVE-2023-38408"]   # OpenSSH ssh-agent
BANDS = ["top 1%", "1-5%", "5-10%", "10-25%", "25-50%", "50-100%"]


def _vuln(conn, cve):
    r = conn.execute("select cvss_score, cvss_vector, published, cwe from cves where cve_id=?",
                     (cve,)).fetchone()
    if not r:
        return None
    e = conn.execute("select epss, percentile from epss where cve_id=?", (cve,)).fetchone()
    k = conn.execute("select date_added from kev where cve_id=?", (cve,)).fetchone()
    return {"cve_id": cve, "cvss_score": r["cvss_score"] or 0.0, "cvss_vector": r["cvss_vector"],
            "published": (r["published"] or "")[:10], "cwe": r["cwe"] or "",
            "epss_score": e["epss"] if e else 0.0, "epss_percentile": e["percentile"] if e else 0.0,
            "in_kev": bool(k), "kev_added": k["date_added"] if k else "",
            "port": 0, "confidence": "version-confirmed"}


def main(cves) -> int:
    st = risk_score.model_status()
    print(f"Exploit model: {st['engine']}  (trained: {st['trained']}, "
          f"model share {st['metrics'].get('blend_w', '-')})\n")
    conn = get_intel_db()
    try:
        vulns = [v for v in (_vuln(conn, c) for c in cves) if v]
    finally:
        conn.close()
    missing = [c for c in cves if c not in {v["cve_id"] for v in vulns}]
    if missing:
        print(f"Not in the offline database: {', '.join(missing)}\n")
    if not vulns:
        return 1
    km, model, meta = risk_score._load()
    blend = band = None
    if model is not None and "points_edges" in meta:
        rows = []
        for v in vulns:
            row = {"epss_percentile": v["epss_percentile"], "cvss_score": v["cvss_score"],
                   "age_days": 0, "cwe": v["cwe"]}   # age is not used (dropped)
            row.update(vector_parts(v["cvss_vector"]))
            rows.append(row)
        blend = km.blend(meta, km.logits(model, meta, rows), [v["epss_percentile"] for v in vulns])
        band = np.searchsorted(-np.asarray(meta["points_edges"]), -blend, side="left")
    host = {"services": [], "vulnerabilities": vulns}
    risk_score.score_host(host)
    for i, v in enumerate(vulns):
        kev = f"KEV since {v['kev_added']}" if v["in_kev"] else "not on KEV"
        print(f"{v['cve_id']}  (published {v['published']})")
        print(f"  CVSS {v['cvss_score']:.1f} | EPSS {v['epss_score']:.4f} "
              f"(percentile {v['epss_percentile']:.3f}) | {kev}")
        if blend is not None:
            print(f"  model + EPSS blend {blend[i]:.3f} -> band {BANDS[min(band[i], 5)]}")
        print(f"  exploit points {25 * v['exploit_likelihood']:.1f} of 25 | "
              f"RISK {v['ml_risk_score']:.1f} (grade {risk_score.grade_from_score(v['ml_risk_score'])})")
        for r in v["ml_reasons"]:
            print(f"     - {r}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main([a.upper() for a in sys.argv[1:]] or DEFAULT))
