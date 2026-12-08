"""
Ranking and calibration metrics for the KEV model (numpy only, no scikit-learn).

Every function takes y (labels: 1 = added to KEV, 0 = not) and s / p (scores:
higher = more likely to be exploited). Equal scores are always counted together,
so a result never depends on the order of the rows in the file.
"""
from __future__ import annotations

import numpy as np


def _curve(y, s):
    """Cumulative true / false positives at each distinct score, highest score first."""
    y = np.asarray(y, dtype=float)
    s = np.asarray(s, dtype=float)
    order = np.argsort(-s, kind="mergesort")
    y, s = y[order], s[order]
    last = np.r_[np.where(np.diff(s))[0], y.size - 1]      # last index of each tie group
    tp = np.cumsum(y)[last]
    fp = (last + 1) - tp
    return tp, fp, y.sum(), y.size - y.sum()


def average_precision(y, s) -> float:
    """PR-AUC as average precision (step-wise, ties grouped, like scikit-learn)."""
    tp, fp, pos, _ = _curve(y, s)
    if pos == 0:
        raise ValueError("no positives")
    precision = tp / (tp + fp)
    recall = tp / pos
    return float(np.sum(np.diff(np.r_[0.0, recall]) * precision))


def roc_auc(y, s) -> float:
    """Area under the ROC curve (trapezoid; a tie counts as half)."""
    tp, fp, pos, neg = _curve(y, s)
    if pos == 0 or neg == 0:
        raise ValueError("need both positives and negatives")
    tpr = np.r_[0.0, tp / pos]
    fpr = np.r_[0.0, fp / neg]
    return float(np.sum(np.diff(fpr) * (tpr[1:] + tpr[:-1]) / 2))


def coverage_at(y, s, frac: float) -> dict:
    """Fix the top `frac` of CVEs by score.
    coverage = share of the exploited CVEs that were fixed (recall),
    efficiency = share of the fixed CVEs that were exploited (precision).
    CVEs tied at the cut are counted in proportion (expected value of a random pick)."""
    y = np.asarray(y, dtype=float)
    s = np.asarray(s, dtype=float)
    k = max(1, int(round(frac * y.size)))
    thr = np.sort(s)[::-1][k - 1]
    above, tie = s > thr, s == thr
    need = k - above.sum()
    caught = y[above].sum() + y[tie].sum() * need / tie.sum()
    return {"coverage": float(caught / y.sum()), "efficiency": float(caught / k)}


def brier(y, p) -> float:
    """Mean squared gap between the predicted probability and the real 0/1 answer."""
    return float(np.mean((np.asarray(p, dtype=float) - np.asarray(y, dtype=float)) ** 2))


def calibration_bins(y, p, bins: int = 10) -> list[dict]:
    """Equal-size groups by predicted probability: mean prediction vs real rate."""
    y = np.asarray(y, dtype=float)
    p = np.asarray(p, dtype=float)
    order = np.argsort(p, kind="mergesort")
    out = []
    for part in np.array_split(order, bins):
        if part.size:
            out.append({"mean_p": float(p[part].mean()), "rate": float(y[part].mean()),
                        "n": int(part.size)})
    return out


def bootstrap(y, scores: dict, metric, n: int = 1000, seed: int = 0) -> dict:
    """Stratified, paired bootstrap: every resample keeps the same number of positives
    and negatives, and every scorer is measured on the same resamples."""
    rng = np.random.default_rng(seed)
    y = np.asarray(y)
    pos = np.where(y == 1)[0]
    neg = np.where(y == 0)[0]
    arrays = {k: np.asarray(v, dtype=float) for k, v in scores.items()}
    out = {k: [] for k in arrays}
    for _ in range(n):
        idx = np.r_[rng.choice(pos, pos.size), rng.choice(neg, neg.size)]
        for k, s in arrays.items():
            out[k].append(metric(y[idx], s[idx]))
    return {k: np.array(v) for k, v in out.items()}


def ci(a, alpha: float = 0.05) -> tuple[float, float]:
    """Two-sided (1 - alpha) percentile interval of bootstrap values."""
    return float(np.quantile(a, alpha / 2)), float(np.quantile(a, 1 - alpha / 2))
