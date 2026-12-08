"""
Graphs for the exploitation model (ML plan step D). PNG files go to docs/ml/.

Reads (no training, no network): docs/ml/results.json, data/ml/test_scores.npz,
docs/ml/dataset_card.md and, if present, docs/ml/importance.json.
  python -m ml.plots               -> all graphs (needs matplotlib)
  python -m ml.plots --importance  -> computes docs/ml/importance.json (needs torch, no matplotlib)
Colors: one fixed color per method in every graph; line styles differ too, so the graphs
also read in black and white.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import numpy as np

from ml import metrics as mt

DOCS = Path("docs/ml")
RESULTS = DOCS / "results.json"
SCORES = Path("data/ml/test_scores.npz")
CARD = DOCS / "dataset_card.md"
IMPORTANCE = DOCS / "importance.json"

TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"
STYLE = {   # method -> (label, color, line style, width): fixed in every graph
    "blend": ("Final score (model + EPSS)", "#257de0", "-", 2.6),
    "mlp": ("Neural network alone", "#f47230", "-", 1.8),
    "logreg": ("Logistic regression", "#00b894", "--", 1.8),
    "epss_only": ("EPSS only", "#f2a600", "-.", 1.8),
    "cvss_only": ("CVSS only", "#ee7fac", ":", 2.2),
    "shimizu_rule": ("Shimizu rule [3]", "#008a17", (0, (5, 2, 1, 2)), 1.8),
}


def _plt():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 11, "axes.edgecolor": "#bfbfbf",
        "axes.labelcolor": TEXT, "xtick.color": TEXT2, "ytick.color": TEXT2,
        "axes.titlesize": 13, "axes.titleweight": "bold", "axes.titlecolor": TEXT,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
        "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
        "axes.axisbelow": True,
        "figure.dpi": 150, "savefig.bbox": "tight", "savefig.facecolor": "white"})
    return plt


def _save(fig, name, out):
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / name)
    import matplotlib.pyplot as plt
    plt.close(fig)
    return out / name


def card_counts(card: Path = CARD):
    """(snapshot, split, rows, positives) from the dataset card table."""
    rows = []
    for line in card.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| (\d{4}-\d{2}-\d{2}) \| (\w+) \|.*\| \*\*([\d,]+)\*\* \| \*\*([\d,]+)\*\* \|", line)
        if m:
            rows.append((m[1], m[2], int(m[3].replace(",", "")), int(m[4].replace(",", ""))))
    return rows


def dataset(out=DOCS, card=CARD):
    plt = _plt()
    rows = card_counts(card)
    labels = [f"{s[:4]}\n{sp}" for s, sp, _, _ in rows]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.4))
    for ax, idx, title in ((axes[0], 2, "CVEs per snapshot"), (axes[1], 3, "Real attacks (KEV) per snapshot")):
        vals = [r[idx] for r in rows]
        bars = ax.bar(labels, vals, color="#257de0", width=0.6, edgecolor="white", linewidth=2)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, v, f"{v:,}", ha="center", va="bottom", fontsize=10, color=TEXT)
        ax.set_title(title, loc="left")
        ax.grid(axis="x", visible=False)
        ax.margins(y=0.15)
    axes[0].yaxis.set_major_formatter(lambda v, _: f"{int(v / 1000)}k")
    fig.suptitle("Dataset: NVD + EPSS + CISA KEV (test 2026 = 8-month window)", x=0.01, ha="left",
                 fontsize=10, color=TEXT2, y=1.0)
    fig.tight_layout()
    return _save(fig, "dataset.png", out)


def training_curves(r, out=DOCS):
    plt = _plt()
    fig, axes = plt.subplots(1, 3, figsize=(12, 4))
    for key in ("mlp", "logreg"):
        h = r["history"][key]
        ep = [x["epoch"] for x in h]
        label, color, ls, lw = STYLE[key]
        axes[0].plot(ep, [x["train_loss"] for x in h], color=color, ls=ls, lw=lw, label=label)
        axes[1].plot(ep, [x["val_loss"] for x in h], color=color, ls=ls, lw=lw, label=label)
        axes[2].plot(ep, [x["val_pr_auc"] for x in h], color=color, ls=ls, lw=lw, label=label)
        best = max(h, key=lambda x: x["val_pr_auc"])
        axes[2].plot(best["epoch"], best["val_pr_auc"], "o", ms=8, color=color,
                     markeredgecolor="white", markeredgewidth=2)
    for ax, title in zip(axes, ("Training loss", "Validation loss (2025)", "Validation PR-AUC (2025)")):
        ax.set_title(title, loc="left")
        ax.set_xlabel("Epoch")
    axes[2].annotate("best epoch (kept)", xy=(0.98, 0.04), xycoords="axes fraction", ha="right",
                     fontsize=9, color=TEXT2)
    axes[0].legend(loc="upper right")
    fig.tight_layout()
    return _save(fig, "training_curves.png", out)


def _curves(y, s):
    tp, fp, pos, neg = mt._curve(y, s)
    return tp, fp, pos, neg


def pr_curve(scores, r, out=DOCS):
    plt = _plt()
    y = scores["y"]
    fig, ax = plt.subplots(figsize=(10, 6.25))
    for key, (label, color, ls, lw) in STYLE.items():
        tp, fp, pos, _ = _curves(y, scores[key])
        prec = tp / (tp + fp)
        ap = r["test"][key]["pr_auc"]
        ax.step(np.r_[0, tp / pos], np.r_[prec[0], prec], where="post", color=color, ls=ls, lw=lw,
                label=f"{label}  (PR-AUC {ap:.4f})")
    ax.axhline(r["base_rate_test"], color="#9c9c9c", lw=1.2, ls="--")
    ax.text(0.0, r["base_rate_test"] * 1.15, "random guess", ha="left", fontsize=9, color=TEXT2)
    ax.set_yscale("log")
    ax.set_xlabel("Recall: share of real attacks found")
    ax.set_ylabel("Precision: share of flagged CVEs really attacked (log scale)")
    ax.set_title(f"Precision-Recall, test {r['test_window'][0]} to {r['test_window'][1]}", loc="left")
    ax.legend(loc="upper right", fontsize=9.5)
    return _save(fig, "pr_curve.png", out)


def roc_curve(scores, r, out=DOCS):
    plt = _plt()
    y = scores["y"]
    fig, ax = plt.subplots(figsize=(10, 6.25))
    for key, (label, color, ls, lw) in STYLE.items():
        tp, fp, pos, neg = _curves(y, scores[key])
        ax.plot(np.r_[0, fp / neg], np.r_[0, tp / pos], color=color, ls=ls, lw=lw,
                label=f"{label}  (ROC-AUC {r['test'][key]['roc_auc']:.3f})")
    ax.plot([0, 1], [0, 1], color="#9c9c9c", lw=1.2, ls="--")
    ax.text(0.62, 0.56, "random guess", fontsize=9, color=TEXT2, rotation=32)
    ax.set_xlabel("False positive rate: safe CVEs flagged")
    ax.set_ylabel("True positive rate: real attacks found")
    ax.set_title(f"ROC curve, test {r['test_window'][0]} to {r['test_window'][1]}", loc="left")
    ax.legend(loc="lower right", fontsize=9.5)
    return _save(fig, "roc_curve.png", out)


def coverage_effort(scores, r, out=DOCS, max_frac=0.2):
    plt = _plt()
    y = scores["y"]
    fig, ax = plt.subplots(figsize=(10, 6.25))
    for key, (label, color, ls, lw) in STYLE.items():
        tp, fp, pos, _ = _curves(y, scores[key])
        effort = (tp + fp) / y.size
        keep = effort <= max_frac
        ax.plot(100 * np.r_[0, effort[keep]], 100 * np.r_[0, tp[keep] / pos], color=color, ls=ls, lw=lw,
                label=label)
    ax.plot([0, 100 * max_frac], [0, 100 * max_frac], color="#9c9c9c", lw=1.2, ls="--")
    ax.text(100 * max_frac, 100 * max_frac + 1.5, "random", ha="right", fontsize=9, color=TEXT2)
    for f in (1, 5, 10):
        ax.axvline(f, color=GRID, lw=1.2, zorder=0)
    b = r["test"]["blend"]
    for f in (1, 5, 10):
        c = 100 * b[f"top{f}pct"]["coverage"]
        ax.annotate(f"{c:.0f}%", (f, c), textcoords="offset points", xytext=(4, 6), fontsize=9,
                    color=TEXT)
    ax.set_xlabel("Effort: % of CVEs fixed (highest score first)")
    ax.set_ylabel("Coverage: % of real attacks caught")
    ax.set_title("Coverage vs effort (labels: final score at 1%, 5%, 10%)", loc="left")
    ax.legend(loc="lower right", fontsize=9.5)
    return _save(fig, "coverage_effort.png", out)


def calibration(r, out=DOCS):
    plt = _plt()
    bins = r["calibration"]["mlp_test_bins"]
    pred = np.array([b["mean_p"] for b in bins])
    obs = np.array([b["rate"] for b in bins])
    fig, ax = plt.subplots(figsize=(10, 6.25))
    lo = max(min(pred.min(), obs[obs > 0].min() if (obs > 0).any() else pred.min()) / 2, 1e-6)
    hi = max(pred.max(), obs.max()) * 2
    ax.plot([lo, hi], [lo, hi], color="#9c9c9c", lw=1.2, ls="--", label="perfect calibration")
    label, color, _, _ = STYLE["mlp"]
    ax.plot(pred, np.where(obs > 0, obs, np.nan), "-o", color=color, lw=1.8, ms=8,
            markeredgecolor="white", markeredgewidth=2, label=f"{label} (10 equal-size groups)")
    zero = obs == 0
    if zero.any():
        ax.plot(pred[zero], np.full(zero.sum(), lo * 1.2), "v", color=color, ms=8,
                label="group with no real attack")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(lo, hi)
    ax.set_ylim(lo, hi)
    ax.set_xlabel("Predicted probability (log)")
    ax.set_ylabel("Real share attacked (log)")
    ax.set_title("Calibration on the test window (8 months; model trained for 12)", loc="left")
    ax.legend(loc="upper left", fontsize=9.5)
    return _save(fig, "calibration.png", out)


def blend_choice(r, out=DOCS):
    plt = _plt()
    curve = r["blend"]["curve"]
    w = [c["w"] for c in curve]
    v = [c["val_pr_auc"] for c in curve]
    fig, ax = plt.subplots(figsize=(10, 5))
    ax.plot(w, v, "-o", color="#257de0", lw=2, ms=8, markeredgecolor="white", markeredgewidth=2)
    k = w.index(r["blend"]["w"])
    ax.annotate(f"chosen w = {w[k]:.1f}", (w[k], v[k]), textcoords="offset points", xytext=(10, 8),
                fontsize=10, color=TEXT)
    ax.annotate("EPSS alone", (0, v[0]), textcoords="offset points", xytext=(6, -16), fontsize=9,
                color=TEXT2)
    ax.annotate("model alone", (1, v[-1]), textcoords="offset points", xytext=(-70, -16), fontsize=9,
                color=TEXT2)
    ax.set_xlabel("w = share of the neural network in the final score (rest = EPSS)")
    ax.set_ylabel("Validation PR-AUC (2025)")
    ax.set_title("Choosing the blend on validation", loc="left")
    return _save(fig, "blend_choice.png", out)


READABLE = {
    "epss_percentile": "EPSS percentile", "cvss": "CVSS score", "log_age": "Age",
    "cvss_v2": "Old CVSS v2 score", "av_network": "Attack over network",
    "av_adjacent": "Attack from nearby network", "av_local": "Attack needs local access",
    "ac_low": "Attack is easy", "pr_none": "No login needed", "pr_low": "Low-level login enough",
    "ui_none": "No user click needed", "scope_changed": "Can reach other parts",
    "conf_high": "High data-theft impact", "integ_high": "High data-change impact",
    "avail_high": "High outage impact", "CWE type": "CWE (weakness type)",
}


def feature_importance(imp, out=DOCS):
    plt = _plt()
    items = sorted(imp["features"].items(), key=lambda kv: kv[1])
    names = [READABLE.get(k, k) for k, _ in items]
    vals = [v for _, v in items]
    fig, ax = plt.subplots(figsize=(10, max(4, 0.32 * len(names) + 1)))
    ax.barh(names, vals, color="#f47230", height=0.6, edgecolor="white", linewidth=2)
    for i, v in enumerate(vals):
        ax.text(v, i, f" {v:+.3f} " if v >= 0 else f"{v:+.3f}  ", va="center",
                ha="left" if v >= 0 else "right", fontsize=9, color=TEXT)
    ax.axvline(0, color="#9c9c9c", lw=1)
    ax.margins(x=0.12)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel(f"Drop in validation {imp['metric']} when the feature is shuffled")
    ax.set_title("Feature importance (permutation, neural network)", loc="left")
    return _save(fig, "feature_importance.png", out)


def importance(dataset=Path("data/ml/dataset.csv"), out_json=IMPORTANCE, repeats=5, seed=0):
    """Permutation importance on the validation year (needs torch, not matplotlib)."""
    from ml import kev_model as km
    from ml import train_kev as tk
    model, meta = km.load()
    parts, _ = tk.load(dataset)
    val = parts["val"]
    raw = np.hstack([val["base"], tk._cwe_block(val["cwe"], meta["cwes"])])
    X = km.drop_columns(((raw - np.array(meta["mean"])) / np.array(meta["std"])).astype(np.float32), meta)
    y = val["y"]
    base = mt.roc_auc(y, tk._logits(model, X))
    names = meta["features"]
    groups = {}
    for i, n in enumerate(names):
        if n in meta.get("dropped", []):
            continue
        groups.setdefault("CWE type" if n.startswith("cwe:") else n, []).append(i)
    rng = np.random.default_rng(seed)
    res = {}
    for g, cols in groups.items():
        drops = []
        for _ in range(repeats):
            Xp = X.copy()
            Xp[:, cols] = Xp[rng.permutation(len(Xp))][:, cols]
            drops.append(base - mt.roc_auc(y, tk._logits(model, Xp)))
        res[g] = float(np.mean(drops))
    out = {"metric": "ROC-AUC", "base": base, "repeats": repeats, "features": res}
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"importance -> {out_json}")
    return out


def all_graphs(results=RESULTS, scores=SCORES, card=CARD, imp=IMPORTANCE, out=DOCS):
    r = json.loads(Path(results).read_text(encoding="utf-8"))
    sc = dict(np.load(scores))
    made = [dataset(out, card), training_curves(r, out), pr_curve(sc, r, out), roc_curve(sc, r, out),
            coverage_effort(sc, r, out), calibration(r, out), blend_choice(r, out)]
    if Path(imp).exists():
        made.append(feature_importance(json.loads(Path(imp).read_text(encoding="utf-8")), out))
    for m in made:
        print(f"  {m}")
    return made


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="ML graphs (step D)")
    ap.add_argument("--importance", action="store_true", help="compute importance.json (needs torch)")
    a = ap.parse_args()
    if a.importance:
        importance()
    else:
        all_graphs()
