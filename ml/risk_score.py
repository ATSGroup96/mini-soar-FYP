"""
Explainable risk scoring (step E of the ML plan).

Every finding gets a risk score 0..100 from one transparent formula (the explainable
risk score of the proposal). Its exploit part comes from machine learning trained on
real data:

  blend s = w * rank(model score) + (1 - w) * EPSS percentile
      model: ml/kev_model.py, trained on NVD + EPSS + CISA KEV (ml/train_kev.py),
      w chosen on the validation year (data/model/kev_meta.json)
  exploit share L = real attack rate of the band s falls in (top 1 %, 1-5 %, 5-10 %,
      10-25 %, 25-50 %, 50-100 %) / real attack rate of the top 1 %, measured on the
      validation year (points_share; isotonic: a lower band never gets more); this keeps
      the exploit points for the top of the list, where the real attacks are
      without PyTorch or a trained model: L = EPSS / 0.088 (the EPSS band of [3]), max 1

  points = 40 * CVSS/10          severity
         + 25 * L                chance of real attack
         + 20 * on CISA KEV      attack already confirmed
         + 18 * default password on that service
         +  8 * service criticality (ssh/rdp/db high)
         +  6 * internet facing
         +  4 * open-port exposure of the host
         +  6 * rogue (unauthorized) device
  risk   = points * (1.0 if the vulnerable version is confirmed, else 0.75), cut to 0..100
  KEV band (the "Critical" band of Shimizu [3], "KEV first" of the proposal):
           on CISA KEV with a confirmed version -> at least 80 (grade F);
           every other finding                  -> at most 79,
           so a finding attacked in the wild always ranks above one that is not

The weights are a design choice of this project (as the proposal states); only L is
learned from data, because no real labelled data exists for the network context.
Explanations are exact: every term is listed with its points, then the version
discount and the KEV band, and the lines add up to the score.

Public API:
  exploit_likelihood(vulns)  -> L for each finding
  score_vector(vec)          -> (score, [ {feature, contribution, why}, ... ])
  score_host(host_result)    -> sets ml_risk_score + ml_reasons per finding, host risk + grade
  grade_from_score(score)    -> 'A'..'F'
  model_status()             -> which exploit model is active
"""
from __future__ import annotations

from datetime import date
from functools import lru_cache

import numpy as np

from .features import (FEATURE_NAMES, FEATURE_EXPLANATION, WATCHLIST_REASON,  # noqa: F401
                       explain, vuln_to_features)

# points per term (before the confidence factor)
WEIGHTS = {"cvss": 40.0, "exploit_likelihood": 25.0, "in_kev": 20.0, "has_default_cred": 18.0,
           "service_criticality": 8.0, "internet_facing": 6.0, "asset_exposure": 4.0,
           "rogue_asset": 6.0}
UNCONFIRMED_FACTOR = 0.75
KEV_FLOOR = 80.0          # confirmed KEV findings: grade F
NON_KEV_CAP = 79.0        # everything else stays below the KEV band (79 also when rounded)
_IDX = {n: i for i, n in enumerate(FEATURE_NAMES)}


# ---------------------------------------------------------------- exploit model
@lru_cache(maxsize=1)
def _load():
    """(kev_model module, model, meta); model None when PyTorch or the files are missing."""
    try:
        from . import kev_model as km
    except Exception:                      # PyTorch not installed
        return None, None, None
    if not ((km.MODEL_DIR / km.WEIGHTS).exists() and (km.MODEL_DIR / km.META).exists()):
        return km, None, None
    try:
        model, meta = km.load()
        return km, model, meta
    except Exception:
        return km, None, None


def _intel_extra(cve_ids) -> dict:
    """CWE and publish date per CVE from the offline database ({} if unavailable)."""
    if not cve_ids:
        return {}
    out = {}
    try:
        from common.db import get_intel_db
        conn = get_intel_db()
        try:
            for cid in cve_ids:
                r = conn.execute("select cwe, published from cves where cve_id=?", (cid,)).fetchone()
                if r:
                    out[cid] = (r["cwe"] or "", r["published"])
        finally:
            conn.close()
    except Exception:
        return {}
    return out


def _age_days(published) -> int:
    try:
        return max(0, (date.today() - date.fromisoformat(str(published)[:10])).days)
    except (TypeError, ValueError):
        return 0


def _epss_rule(vulns) -> np.ndarray:
    return np.clip(np.array([float(v.get("epss_score") or 0.0) for v in vulns]) / 0.088, 0.0, 1.0)


def exploit_likelihood(vulns: list[dict]) -> np.ndarray:
    """L in 0..1 for each finding: calibrated model + EPSS blend, or the EPSS rule of [3].
    Findings without a CVE (Nuclei / NetExec) go through the same model with their
    mapped inputs (ml/finding_map.py): CVSS-equivalent, template vector, EPSS 0."""
    pct = np.clip(np.array([float(v.get("epss_percentile") or 0.0) for v in vulns]), 0.0, 1.0)
    km, model, meta = _load()
    if model is None or not vulns or "points_edges" not in meta:
        return _epss_rule(vulns)
    try:
        from .real_dataset import vector_parts
        extra = _intel_extra({v["cve_id"] for v in vulns if v.get("cve_id")})
        rows = []
        for v, p in zip(vulns, pct):
            cwe, published = extra.get(v.get("cve_id"), ("", None))
            row = {"epss_percentile": float(p), "cvss_score": float(v.get("cvss_score") or 0.0),
                   "age_days": _age_days(published), "cwe": cwe}
            row.update(vector_parts(v.get("cvss_vector")))
            rows.append(row)
        z = km.logits(model, meta, rows)
        return km.points_share(meta, km.blend(meta, z, pct))
    except Exception:
        return _epss_rule(vulns)


def model_status() -> dict:
    """Which exploit model is in use (shown under Settings -> Engine status)."""
    km, model, meta = _load()
    trained = model is not None and "points_edges" in meta
    metrics = {}
    if trained:
        metrics = {k: meta.get(k) for k in ("round", "trained", "label", "test_snapshot",
                                            "test_pr_auc", "test_pr_auc_ci", "blend_w")}
    return {"engine": "ml+epss" if trained else "epss-only", "trained": trained,
            "torch_installed": km is not None, "metrics": metrics}


# ---------------------------------------------------------------- formula
def grade_from_score(score: float) -> str:
    if score >= 80:
        return "F"
    if score >= 60:
        return "D"
    if score >= 40:
        return "C"
    if score >= 20:
        return "B"
    return "A"


def terms(vec) -> dict:
    """Points of each term before the confidence factor."""
    f = {n: float(vec[i]) for n, i in _IDX.items()}
    return {
        "cvss": WEIGHTS["cvss"] * f["cvss"] / 10.0,
        "exploit_likelihood": WEIGHTS["exploit_likelihood"] * f["exploit_likelihood"],
        "in_kev": WEIGHTS["in_kev"] * f["in_kev"],
        "has_default_cred": WEIGHTS["has_default_cred"] * f["has_default_cred"],
        "service_criticality": WEIGHTS["service_criticality"] * f["service_criticality"],
        "internet_facing": WEIGHTS["internet_facing"] * f["internet_facing"],
        "asset_exposure": WEIGHTS["asset_exposure"] * f["asset_exposure"],
        "rogue_asset": WEIGHTS["rogue_asset"] * f["rogue_asset"],
    }


def formula(vec) -> float:
    t = terms(vec)
    conf = 1.0 if float(vec[_IDX["version_confirmed"]]) > 0.5 else UNCONFIRMED_FACTOR
    return float(min(100.0, max(0.0, sum(t.values()) * conf)))


def kev_band(raw: float, in_kev: bool, confirmed: bool) -> float:
    """Confirmed KEV findings at least KEV_FLOOR, all others at most NON_KEV_CAP."""
    return max(raw, KEV_FLOOR) if (in_kev and confirmed) else min(raw, NON_KEV_CAP)


def _round_to_total(values: list[float], total: float) -> list[float]:
    """Round each value to 0.1 so that the rounded values add up to `total`
    (largest-remainder rounding: no value moves by 0.1 or more)."""
    steps = [round(v * 10) for v in values]
    want = round(total * 10)
    diff = want - sum(steps)
    # give the missing tenths to the values that were rounded the most the other way
    order = sorted(range(len(values)), key=lambda i: (values[i] * 10 - steps[i]) * (1 if diff > 0 else -1),
                   reverse=True)
    for i in order[:abs(diff)]:
        steps[i] += 1 if diff > 0 else -1
    return [s / 10 for s in steps]


def score_vector(vec: list[float]) -> tuple[float, list[dict]]:
    """Score + its exact breakdown, in the order of the formula:

      * every term with points, at its full points
      * an unconfirmed version: one line that takes off 25 % of the total
      * the KEV band (raised to 80, limited to 79) or the 100 maximum: one line

    The lines add up exactly to the returned score (both rounded to 0.1)."""
    t = terms(vec)
    confirmed = float(vec[_IDX["version_confirmed"]]) > 0.5
    in_kev = float(vec[_IDX["in_kev"]]) > 0.5
    lines = [{"feature": n, "contribution": p, "why": explain(n, float(vec[_IDX[n]]))}
             for n, p in t.items() if abs(p) >= 0.005]
    total = sum(t.values())
    if not confirmed:
        drop = total * (1 - UNCONFIRMED_FACTOR)
        if drop >= 0.005:
            lines.append({"feature": "version_confirmed", "contribution": -drop,
                          "why": explain("version_confirmed", 0.0)})
    before_band = total * (1.0 if confirmed else UNCONFIRMED_FACTOR)
    final = kev_band(formula(vec), in_kev, confirmed)
    change = final - before_band
    if abs(change) >= 0.005:
        if change > 0:
            why = "On the attacked list with a confirmed version: raised to 80"
        elif before_band > 100.0 and final == 100.0:
            why = "Limited to the maximum of 100"
        elif in_kev:
            why = "On the attacked list, but the version is not confirmed: limited to 79"
        else:
            why = "Not on the attacked list (CISA KEV): limited to 79"
        lines.append({"feature": "kev_band", "contribution": change, "why": why})
    score = round(final, 1)
    for line, value in zip(lines, _round_to_total([x["contribution"] for x in lines], score)):
        line["contribution"] = value
    return score, [x for x in lines if x["contribution"] != 0]


def score_host(host_result: dict) -> dict:
    """
    Score every finding on a host, attach exploit_likelihood, ml_risk_score and
    ml_reasons, and set the host's risk_score (worst finding) and risk_grade.
    """
    vulns = host_result.get("vulnerabilities", [])
    likelihood = exploit_likelihood(vulns)
    host_max = 0.0
    for v, lk in zip(vulns, likelihood):
        v["exploit_likelihood"] = round(float(lk), 4)
        score, reasons = score_vector(vuln_to_features(v, host_result, float(lk)))
        v["ml_risk_score"] = score
        # rebuilt on every call, so scoring a host twice never doubles the list
        watched = v.get("on_watchlist") or WATCHLIST_REASON in (v.get("ml_reasons") or [])
        v["ml_reasons"] = ([WATCHLIST_REASON] if watched else []) + [
            f"{r['why']} ({'+' if r['contribution'] >= 0 else ''}{r['contribution']})"
            for r in reasons
        ]
        host_max = max(host_max, score)

    # a host with default creds but no matched CVE still carries real risk
    if not vulns and any(s.get("has_default_cred") for s in host_result.get("services", [])):
        host_max = max(host_max, 65.0)

    host_result["risk_score"] = round(host_max, 1)
    host_result["risk_grade"] = grade_from_score(host_max)
    return host_result
