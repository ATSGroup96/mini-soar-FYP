"""
Train and evaluate the exploitation model on the real dataset (ML plan step C, round 2).

Round 1 (train 2022-2023, val 2024, test 2025) is kept in docs/ml/results_round1.md: there the
model was behind EPSS alone. Round 2 fixes what round 1 showed, using only train + validation,
and is judged on a test year that was never looked at (2026-03-01 to 2026-11-01).

Order (fixed before the run):
  1. read data/ml/dataset.csv -> train (2022, 2023, 2024), val (2025), test (2026)
  2. settings on VALIDATION only: CWE types {10, 15, 25} x age feature {on, off} x equal weight
     per training year {off, on}; positive weight = sqrt(negatives / positives); 2 seeds each.
     Within 10 % of the best mean val PR-AUC the simplest wins (fewer CWE, no age, no year weight)
  3. chosen MLP with 5 seeds (early stopping on val PR-AUC), median-val seed kept; LogReg baseline
  4. Platt calibration on validation; blend weight w (model rank vs EPSS percentile) chosen on
     validation from 0.0, 0.1, ... 1.0 (within 10 % of the best: the smaller w, i.e. more EPSS)
  5. TEST, opened once: blend, MLP, LogReg, EPSS-only, CVSS-only, Shimizu rule [3]
  6. exploit points on validation (fit_points): real attack rate per band of the blend score
     (top 1 %, 1-5 %, ...), made non-increasing (isotonic), scaled to the top 1 % (used by
     the live risk score; does not change the ranking)
Outputs: data/model/kev_mlp.pt + kev_meta.json, docs/ml/results.json + results.md,
         data/ml/test_scores.npz (for the graphs, not in git)
Run:     python -m ml.train_kev
         python -m ml.train_kev --points-only   (step 6 only, for the saved model)
"""
from __future__ import annotations

import copy
import csv
import json
import math
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from torch import nn

from ml import kev_model as km
from ml import metrics as mt
from ml import real_dataset as rd

DATASET = Path("data/ml/dataset.csv")
RESULTS_JSON = Path("docs/ml/results.json")
RESULTS_MD = Path("docs/ml/results.md")
SCORES_NPZ = Path("data/ml/test_scores.npz")

# ---- fixed before the run: search grid, tie rule, seeds, training settings ----
GRID_CWE = (10, 15, 25)
GRID_AGE = (True, False)          # use the log_age feature?
GRID_BALANCE = (False, True)      # equal total weight for each training year?
SELECT_SEEDS = (1, 2)
FINAL_SEEDS = (11, 12, 13, 14, 15)
TIE_REL = 0.10                    # within 10 % of the best counts as a tie
BLEND_W = tuple(i / 10 for i in range(11))
HIDDEN = (32, 16)
DROPOUT = 0.2
LR = 1e-3
WEIGHT_DECAY = 1e-4
BATCH = 2048
MAX_EPOCHS = 60
PATIENCE = 8
TOP_FRACS = (0.01, 0.05, 0.10)
SHIMIZU_EPSS = 0.088          # [3]: KEV first (not applicable: removed), then EPSS >= 0.088, then CVSS >= 7
BOOTSTRAP_N = 1000

NBASE = 3 + len(km.VECTOR_PARTS)   # features before the CWE block


# ---------------------------------------------------------------- data
def load(path: Path = DATASET):
    """Compact arrays per split. The non-CWE part comes from km.encode itself."""
    parts = {s: {"base": [], "cwe": [], "y": [], "cvss": [], "epss": [], "pct": [], "snap": []}
             for s in ("train", "val", "test")}
    sample = []                                     # first train rows, for the parity check
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            d = parts[r["split"]]
            d["base"].append(km.encode(r, [])[:NBASE])
            d["cwe"].append(r["cwe"] or "")
            d["y"].append(float(r["label"]))
            d["cvss"].append(float(r["cvss_score"]))
            d["epss"].append(float(r["epss"]))
            d["pct"].append(float(r["epss_percentile"]))
            d["snap"].append(r["snapshot"])
            if r["split"] == "train" and len(sample) < 200:
                sample.append(r)
    for s, d in parts.items():
        for k in ("base", "y", "cvss", "epss", "pct"):
            d[k] = np.asarray(d[k], dtype=np.float32)
        if d["y"].size == 0 or d["y"].sum() == 0:
            raise RuntimeError(f"split '{s}' has no rows or no positives: rebuild the dataset")
    return parts, sample


def _cwe_block(cwes_of_rows, cwes) -> np.ndarray:
    """Same CWE one-hot as km.encode (top types, then 'other', then 'unknown')."""
    idx = {c: i for i, c in enumerate(cwes)}
    b = np.zeros((len(cwes_of_rows), len(cwes) + 2), dtype=np.float32)
    for i, c in enumerate(cwes_of_rows):
        if c in km.UNKNOWN_CWE:
            b[i, -1] = 1
        elif c in idx:
            b[i, idx[c]] = 1
        else:
            b[i, -2] = 1
    return b


def matrices(parts: dict, cwes, dropped=()):
    """Standardized matrices; mean / std from TRAIN only; dropped features set to 0."""
    raw = {s: np.hstack([d["base"], _cwe_block(d["cwe"], cwes)]) for s, d in parts.items()}
    mu, sd = km.fit_scaler(raw["train"])
    meta = {"features": km.feature_names(cwes), "dropped": list(dropped)}
    X = {s: km.drop_columns(((x - mu) / sd).astype(np.float32), meta) for s, x in raw.items()}
    return X, mu, sd


def year_weights(snaps) -> np.ndarray:
    """Row weights that give every training year the same total weight (mean weight 1)."""
    snaps = np.asarray(snaps)
    years, counts = np.unique(snaps, return_counts=True)
    per = {y: len(snaps) / (len(years) * c) for y, c in zip(years, counts)}
    return np.array([per[s] for s in snaps], dtype=np.float32)


def _pos_weight(y) -> float:
    return math.sqrt(float((y == 0).sum()) / float(y.sum()))


# ---------------------------------------------------------------- training
def train_one(kind: str, Xtr, ytr, Xva, yva, pos_weight: float, seed: int, row_w=None):
    """One training run with early stopping on validation PR-AUC; returns the best epoch."""
    torch.manual_seed(seed)
    np.random.seed(seed)
    n_in = Xtr.shape[1]
    model = km.KevMLP(n_in, HIDDEN, DROPOUT) if kind == "mlp" else km.KevLogReg(n_in)
    opt = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    pw = torch.tensor(pos_weight, dtype=torch.float32)
    loss_rows = nn.BCEWithLogitsLoss(pos_weight=pw, reduction="none")
    xt, yt = torch.from_numpy(Xtr), torch.from_numpy(ytr)
    wt = torch.from_numpy(row_w) if row_w is not None else torch.ones(len(xt))
    xv, yv = torch.from_numpy(Xva), torch.from_numpy(yva)
    gen = torch.Generator().manual_seed(seed)
    best_ap, best_state, best_epoch, bad, history = -1.0, None, 0, 0, []
    for epoch in range(1, MAX_EPOCHS + 1):
        model.train()
        perm = torch.randperm(len(xt), generator=gen)
        total = 0.0
        for i in range(0, len(xt), BATCH):
            b = perm[i:i + BATCH]
            opt.zero_grad()
            loss = (loss_rows(model(xt[b]), yt[b]) * wt[b]).mean()
            loss.backward()
            opt.step()
            total += loss.item() * len(b)
        model.eval()
        with torch.no_grad():
            zv = model(xv)
            vloss = loss_rows(zv, yv).mean().item()
        vap = mt.average_precision(yva, zv.numpy())
        history.append({"epoch": epoch, "train_loss": total / len(xt),
                        "val_loss": vloss, "val_pr_auc": vap})
        if vap > best_ap:
            best_ap, best_state, best_epoch, bad = vap, copy.deepcopy(model.state_dict()), epoch, 0
        else:
            bad += 1
            if bad >= PATIENCE:
                break
    model.load_state_dict(best_state)
    model.eval()
    return model, {"seed": seed, "best_epoch": best_epoch, "val_pr_auc": best_ap,
                   "history": history}


def _logits(model, X) -> np.ndarray:
    model.eval()
    with torch.no_grad():
        return model(torch.from_numpy(X)).numpy().astype(float)


def platt(z, y):
    """Calibration p = sigmoid(a*z + b), fitted on validation (plain log-loss)."""
    zt = torch.tensor(z, dtype=torch.float64)
    yt = torch.tensor(y, dtype=torch.float64)
    a = torch.tensor(1.0, dtype=torch.float64, requires_grad=True)
    b = torch.tensor(0.0, dtype=torch.float64, requires_grad=True)
    opt = torch.optim.LBFGS([a, b], lr=0.5, max_iter=200)

    def closure():
        opt.zero_grad()
        loss = nn.functional.binary_cross_entropy_with_logits(a * zt + b, yt)
        loss.backward()
        return loss
    opt.step(closure)
    return float(a.detach()), float(b.detach())


def _sigmoid(x):
    return 1.0 / (1.0 + np.exp(-x))


def pick(trials: list[dict]) -> dict:
    """Best mean val PR-AUC; within TIE_REL of it the simplest wins
    (fewer CWE types, then no age feature, then no year weighting)."""
    best = max(t["val_pr_auc"] for t in trials)
    close = [t for t in trials if t["val_pr_auc"] >= (1 - TIE_REL) * best]
    return sorted(close, key=lambda t: (t["top_cwe"], int(t["use_age"]), int(t["balance"])))[0]


def pick_blend(curve: list[dict]) -> dict:
    """Best val PR-AUC over w; within TIE_REL of it the smaller w (more weight on EPSS) wins."""
    best = max(c["val_pr_auc"] for c in curve)
    return min((c for c in curve if c["val_pr_auc"] >= (1 - TIE_REL) * best), key=lambda c: c["w"])


def select(trval: dict) -> tuple[dict, list[dict]]:
    """Settings search. Gets ONLY the train and val splits: the test split is not passed in."""
    assert set(trval) == {"train", "val"}
    ytr, yva = trval["train"]["y"], trval["val"]["y"]
    pw = _pos_weight(ytr)
    trials = []
    for k in GRID_CWE:
        cwes = km.choose_cwes(trval["train"]["cwe"], k)
        for use_age in GRID_AGE:
            X, _, _ = matrices(trval, cwes, () if use_age else ("log_age",))
            for balance in GRID_BALANCE:
                rw = year_weights(trval["train"]["snap"]) if balance else None
                aps = [train_one("mlp", X["train"], ytr, X["val"], yva, pw, s, rw)[1]["val_pr_auc"]
                       for s in SELECT_SEEDS]
                trials.append({"top_cwe": k, "use_age": use_age, "balance": balance,
                               "val_pr_auc": float(np.mean(aps)), "per_seed": aps})
                print(f"  select: CWE {k:>2}, age {'on ' if use_age else 'off'}, "
                      f"year weight {'on ' if balance else 'off'} -> val PR-AUC {np.mean(aps):.4f}")
    return pick(trials), trials


# ---------------------------------------------------------------- evaluation
def evaluate(y, s) -> dict:
    out = {"pr_auc": mt.average_precision(y, s), "roc_auc": mt.roc_auc(y, s)}
    for f in TOP_FRACS:
        out[f"top{int(round(f * 100))}pct"] = mt.coverage_at(y, s, f)
    return out


POINTS_TOP = 0.01                 # the exploit points are full at the top 1 % rate
POINTS_BANDS = (0.01, 0.05, 0.10, 0.25, 0.50, 1.0)


def isotonic_down(rates, weights) -> list[float]:
    """Pool-adjacent-violators: the closest non-increasing sequence (weighted by rows)."""
    blocks = [[float(r), float(w), 1] for r, w in zip(rates, weights)]
    i = 0
    while i < len(blocks) - 1:
        if blocks[i][0] < blocks[i + 1][0]:
            a, b = blocks[i], blocks[i + 1]
            w = a[1] + b[1]
            blocks[i] = [(a[0] * a[1] + b[0] * b[1]) / w if w else 0.0, w, a[2] + b[2]]
            del blocks[i + 1]
            i = max(i - 1, 0)
        else:
            i += 1
    out = []
    for v, _, c in blocks:
        out += [v] * c
    return out


def fit_points(s_val, y_val) -> dict:
    """Exploit points per band of the blend score, on validation only: the real attack
    rate of each band (top 1 %, 1-5 %, ...), made non-increasing, divided by the top band."""
    s_val = np.asarray(s_val, dtype=float)
    y_val = np.asarray(y_val, dtype=float)
    order = np.argsort(-s_val, kind="mergesort")
    n, lo, table, edges = len(s_val), 0, [], []
    for f in POINTS_BANDS:
        hi = int(round(f * n))
        part = y_val[order[lo:hi]]
        table.append({"band": f"{100 * lo / n:.0f}-{100 * f:.0f}%", "rows": int(part.size),
                      "attacks": int(part.sum()), "rate": float(part.mean()) if part.size else 0.0})
        if f < 1.0:
            edges.append(float(s_val[order[hi - 1]]))     # lowest score inside the band
        lo = hi
    rates = isotonic_down([t["rate"] for t in table], [t["rows"] for t in table])
    top = rates[0] or max(rates) or 1.0
    shares = [r / top for r in rates]
    for t, r, sh in zip(table, rates, shares):
        t.update(rate_isotonic=r, share=sh)
    return {"points_edges": edges, "points_shares": shares, "points_table": table}


def points_only(dataset: Path = DATASET, model_dir: Path = km.MODEL_DIR) -> dict:
    """Add the exploit points curve to the saved model (validation rows only)."""
    model, meta = km.load(model_dir)
    parts, _ = load(dataset)
    val = parts["val"]
    raw = np.hstack([val["base"], _cwe_block(val["cwe"], meta["cwes"])])
    X = km.drop_columns(((raw - np.array(meta["mean"])) / np.array(meta["std"])).astype(np.float32), meta)
    s_val = km.blend(meta, _logits(model, X), val["pct"])
    meta.update(fit_points(s_val, val["y"]))
    km.save(model, meta, model_dir)
    for k in ("points_a", "points_b", "points_ref", "points_share_at_edge"):
        meta.pop(k, None)                                  # the earlier sigmoid curve
    for row in meta["points_table"]:
        print(f"  band {row['band']:>8}: {row['attacks']:>3} attacks in {row['rows']:>7,} CVEs "
              f"(rate {100 * row['rate']:.3f}%, used {100 * row['rate_isotonic']:.3f}%) "
              f"-> {25 * row['share']:.1f} of 25 points")
    print(f"Exploit points curve saved -> {model_dir / km.META}")
    return meta


def _quantiles(z):
    """Strictly increasing score quantiles (for ml_percentile / np.interp)."""
    fr = np.linspace(0, 1, 1001)
    q = np.quantile(np.asarray(z, dtype=float), fr)
    keep = np.r_[True, np.diff(q) > 0]
    return q[keep], fr[keep]


def run(dataset: Path = DATASET, model_dir: Path = km.MODEL_DIR,
        results_json: Path = RESULTS_JSON, results_md: Path = RESULTS_MD,
        scores_npz: Path = SCORES_NPZ) -> dict:
    t0 = time.time()
    parts, sample = load(dataset)
    counts = {s: {"rows": int(d["y"].size), "positives": int(d["y"].sum()),
                  "snapshots": sorted(set(d["snap"]))} for s, d in parts.items()}
    print(f"Data: { {s: (c['rows'], c['positives']) for s, c in counts.items()} }")

    # 1) settings: validation only
    choice, trials = select({"train": parts["train"], "val": parts["val"]})
    dropped = [] if choice["use_age"] else ["log_age"]
    print(f"Chosen: CWE {choice['top_cwe']}, age {'on' if choice['use_age'] else 'off'}, "
          f"year weight {'on' if choice['balance'] else 'off'}")

    # 2) final models
    cwes = km.choose_cwes(parts["train"]["cwe"], choice["top_cwe"])
    X, mu, sd = matrices(parts, cwes, dropped)
    meta = {"features": km.feature_names(cwes), "cwes": cwes, "dropped": dropped,
            "mean": [float(v) for v in mu], "std": [float(v) for v in sd]}
    # parity: the training matrix equals km.encode + standardize + drop, as used live
    enc = np.array([km.encode(r, cwes) for r in sample], dtype=np.float32)
    enc = km.drop_columns(((enc - mu) / sd).astype(np.float32), meta)
    if not np.allclose(enc, X["train"][:len(sample)], atol=1e-5):
        raise RuntimeError("feature parity check failed (training vs km.encode)")
    ytr, yva, yte = parts["train"]["y"], parts["val"]["y"], parts["test"]["y"]
    pw = _pos_weight(ytr)
    rw = year_weights(parts["train"]["snap"]) if choice["balance"] else None
    runs = []
    for s in FINAL_SEEDS:
        model, info = train_one("mlp", X["train"], ytr, X["val"], yva, pw, s, rw)
        runs.append((model, info))
        print(f"  MLP seed {s}: best epoch {info['best_epoch']}, val PR-AUC {info['val_pr_auc']:.4f}")
    ranked = sorted(runs, key=lambda r: r[1]["val_pr_auc"])
    mlp, mlp_info = ranked[len(ranked) // 2]                   # median seed, not the luckiest
    lr_model, lr_info = train_one("logreg", X["train"], ytr, X["val"], yva, pw, FINAL_SEEDS[0], rw)
    print(f"  LogReg: val PR-AUC {lr_info['val_pr_auc']:.4f}")

    # 3) calibration + blend weight, on validation
    zva = _logits(mlp, X["val"])
    a, b = platt(zva, yva)
    la, lb = platt(_logits(lr_model, X["val"]), yva)
    xp, fp = _quantiles(zva)
    meta.update(blend_xp=[float(v) for v in xp], blend_fp=[float(v) for v in fp])
    blend_curve = []
    for w in BLEND_W:
        meta["blend_w"] = w
        blend_curve.append({"w": w, "val_pr_auc": mt.average_precision(
            yva, km.blend(meta, zva, parts["val"]["pct"]))})
    w_pick = pick_blend(blend_curve)
    meta["blend_w"] = w_pick["w"]
    print(f"  Blend: w = {w_pick['w']:.1f} (model share), val PR-AUC {w_pick['val_pr_auc']:.4f}")
    meta.update(fit_points(km.blend(meta, zva, parts["val"]["pct"]), yva))

    # 4) TEST: opened here, once
    te = parts["test"]
    zte = _logits(mlp, X["test"])
    p_mlp = _sigmoid(a * zte + b)
    p_lr = _sigmoid(la * _logits(lr_model, X["test"]) + lb)
    shimizu = np.where(te["epss"] >= SHIMIZU_EPSS, 2.0, np.where(te["cvss"] >= 7.0, 1.0, 0.0))
    scorers = {"blend": km.blend(meta, zte, te["pct"]), "mlp": p_mlp, "logreg": p_lr,
               "epss_only": te["pct"].astype(float), "cvss_only": te["cvss"].astype(float),
               "shimizu_rule": shimizu}
    test = {k: evaluate(yte, s) for k, s in scorers.items()}
    test["mlp"]["brier"] = mt.brier(yte, p_mlp)
    test["logreg"]["brier"] = mt.brier(yte, p_lr)
    seeds_test = [mt.average_precision(yte, _logits(m, X["test"])) for m, _ in runs]

    print("  bootstrap ...")
    bs_pr = mt.bootstrap(yte, scorers, mt.average_precision, n=BOOTSTRAP_N, seed=0)
    bs_roc = mt.bootstrap(yte, scorers, mt.roc_auc, n=BOOTSTRAP_N, seed=0)
    for k in scorers:
        test[k]["pr_auc_ci"] = mt.ci(bs_pr[k])
        test[k]["roc_auc_ci"] = mt.ci(bs_roc[k])
    diffs = {}
    for mine, other in (("blend", "epss_only"), ("blend", "cvss_only"), ("blend", "shimizu_rule"),
                        ("mlp", "epss_only"), ("mlp", "logreg")):
        d = bs_pr[mine] - bs_pr[other]
        diffs[f"{mine}_minus_{other}"] = {
            "pr_auc_diff": test[mine]["pr_auc"] - test[other]["pr_auc"],
            "ci": mt.ci(d), "share_better": float((d > 0).mean())}

    # 5) save
    test_snap = counts["test"]["snapshots"][0]
    meta.update(hidden=list(HIDDEN), dropout=DROPOUT, calib_a=a, calib_b=b,
                label="added to CISA KEV within 12 months", round=2,
                trained=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                choice={k: choice[k] for k in ("top_cwe", "use_age", "balance")},
                seed=mlp_info["seed"], best_epoch=mlp_info["best_epoch"],
                val_pr_auc=mlp_info["val_pr_auc"], test_snapshot=test_snap,
                test_pr_auc=test["blend"]["pr_auc"], test_pr_auc_ci=test["blend"]["pr_auc_ci"])
    km.save(mlp, meta, model_dir)
    scores_npz.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(scores_npz, y=yte, **scorers)
    results = {
        "round": 2, "trained": meta["trained"], "minutes": round((time.time() - t0) / 60, 1),
        "counts": counts, "base_rate_test": float(yte.mean()),
        "test_window": [test_snap, rd.label_end(test_snap)],
        "settings": {"grid_cwe": GRID_CWE, "grid_age": GRID_AGE, "grid_balance": GRID_BALANCE,
                     "pos_weight": "sqrt", "pos_weight_value": pw,
                     "select_seeds": SELECT_SEEDS, "final_seeds": FINAL_SEEDS,
                     "tie_rel": TIE_REL, "blend_w": BLEND_W, "hidden": HIDDEN,
                     "dropout": DROPOUT, "lr": LR, "weight_decay": WEIGHT_DECAY, "batch": BATCH,
                     "max_epochs": MAX_EPOCHS, "patience": PATIENCE,
                     "bootstrap_n": BOOTSTRAP_N, "shimizu_epss": SHIMIZU_EPSS},
        "selection": trials, "choice": meta["choice"], "features": meta["features"],
        "dropped": dropped,
        "mlp_seeds": [{"seed": i["seed"], "best_epoch": i["best_epoch"],
                       "val_pr_auc": i["val_pr_auc"], "test_pr_auc": t}
                      for (_, i), t in zip(runs, seeds_test)],
        "chosen_seed": mlp_info["seed"],
        "history": {"mlp": mlp_info["history"], "logreg": lr_info["history"]},
        "blend": {"curve": blend_curve, "w": meta["blend_w"]},
        "calibration": {"mlp": {"a": a, "b": b}, "logreg": {"a": la, "b": lb},
                        "mlp_test_bins": mt.calibration_bins(yte, p_mlp, 10)},
        "test": test, "differences": diffs,
    }
    results_json.parent.mkdir(parents=True, exist_ok=True)
    results_json.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_md(results, results_md)
    print(f"Done in {results['minutes']} min -> {model_dir / km.WEIGHTS}, {results_md}")
    return results


NAMES = {"blend": "Final score: model + EPSS blend", "mlp": "Neural network (MLP) alone",
         "logreg": "Logistic regression", "epss_only": "EPSS only", "cvss_only": "CVSS only",
         "shimizu_rule": "Shimizu rule [3]"}


def _write_md(r: dict, path: Path) -> None:
    t = r["test"]
    pct = lambda v: f"{100 * v:.1f}%"
    on = lambda v: "on" if v else "off"
    lines = [
        "# Results: exploitation model (ML plan step C, round 2)", "",
        f"Trained: {r['trained']} by `python -m ml.train_kev` ({r['minutes']} min). "
        "Label: added to CISA KEV (12-month window; the test window is "
        f"{r['test_window'][0]} to {r['test_window'][1]}). Data: `docs/ml/dataset_card.md`.", "",
        "Round 1 (test 2025, where the model was behind EPSS alone) is kept in "
        "`docs/ml/results_round1.md`. Round 2 was designed with train + validation only; "
        "the 2026 test year was not looked at before this run.", "",
        "| Split | Snapshots | Rows | Positives |", "|---|---|---|---|",
    ]
    for s, c in r["counts"].items():
        lines.append(f"| {s} | {', '.join(c['snapshots'])} | {c['rows']:,} | {c['positives']} |")
    lines += ["", "## Settings chosen on validation (2025) only",
              "Mean validation PR-AUC of 2 seeds. Rule fixed before the run: within "
              f"{int(r['settings']['tie_rel'] * 100)}% of the best, the simplest wins.", "",
              "| CWE types | Age feature | Equal weight per year | Val PR-AUC |", "|---|---|---|---|"]
    for tr in r["selection"]:
        lines.append(f"| {tr['top_cwe']} | {on(tr['use_age'])} | {on(tr['balance'])} | "
                     f"{tr['val_pr_auc']:.4f} |")
    c = r["choice"]
    lines += ["", f"Chosen: {c['top_cwe']} CWE types, age {on(c['use_age'])}, "
              f"equal year weight {on(c['balance'])}.", "",
              "## Blend with EPSS (chosen on validation)",
              "Final score = w x model rank + (1 - w) x EPSS percentile. w = 0 means EPSS alone.", "",
              "| w | " + " | ".join(f"{x['w']:.1f}" for x in r["blend"]["curve"]) + " |",
              "|---|" + "---|" * len(r["blend"]["curve"]),
              "| Val PR-AUC | " + " | ".join(f"{x['val_pr_auc']:.4f}" for x in r["blend"]["curve"]) + " |",
              "", f"Chosen w = {r['blend']['w']:.1f}.", "",
              f"## Test {r['test_window'][0]} to {r['test_window'][1]} (opened once, after all choices)",
              f"Random ranking would give PR-AUC = positive rate = {r['base_rate_test']:.5f}.", "",
              "| Scorer | PR-AUC (95% CI) | ROC-AUC (95% CI) | Top 1%: coverage / efficiency | "
              "Top 5% | Top 10% |", "|---|---|---|---|---|---|"]
    for k, name in NAMES.items():
        m = t[k]
        cells = [f"{pct(m[f'top{n}pct']['coverage'])} / {pct(m[f'top{n}pct']['efficiency'])}"
                 for n in (1, 5, 10)]
        lines.append(f"| {name} | {m['pr_auc']:.4f} ({m['pr_auc_ci'][0]:.4f}-{m['pr_auc_ci'][1]:.4f}) | "
                     f"{m['roc_auc']:.3f} ({m['roc_auc_ci'][0]:.3f}-{m['roc_auc_ci'][1]:.3f}) | "
                     + " | ".join(cells) + " |")
    lines += ["", "## Differences (paired bootstrap on the test year)", "",
              "| Comparison | PR-AUC difference | 95% CI | Resamples where the first is better |",
              "|---|---|---|---|"]
    for k, d in r["differences"].items():
        mine, other = k.split("_minus_")
        lines.append(f"| {NAMES[mine]} - {NAMES[other]} | {d['pr_auc_diff']:+.4f} | "
                     f"{d['ci'][0]:+.4f} to {d['ci'][1]:+.4f} | {pct(d['share_better'])} |")
    lines += ["", "A difference is only clear when its 95% CI does not include 0.", "",
              "## Stability over 5 seeds (MLP alone)", "",
              "| Seed | Best epoch | Val PR-AUC | Test PR-AUC |", "|---|---|---|---|"]
    for s in r["mlp_seeds"]:
        mark = " (saved: median val)" if s["seed"] == r["chosen_seed"] else ""
        lines.append(f"| {s['seed']}{mark} | {s['best_epoch']} | {s['val_pr_auc']:.4f} | "
                     f"{s['test_pr_auc']:.4f} |")
    tp = [s["test_pr_auc"] for s in r["mlp_seeds"]]
    lines += ["", f"Test PR-AUC over the 5 seeds: {np.mean(tp):.4f} +/- {np.std(tp):.4f}.", "",
              "## Calibration (test)",
              f"Brier score: MLP {t['mlp']['brier']:.6f}, logistic regression {t['logreg']['brier']:.6f}. "
              "The test window is 8 months and training uses 12 months, so probabilities are "
              "only approximate here.", "",
              "## Notes",
              "- EPSS-only ranks by the EPSS percentile on the snapshot date (EPSS predicts 30 days; "
              "our label is up to 12 months).",
              "- Shimizu rule [3]: its first step (KEV) does not apply because CVEs already in KEV "
              "were removed; its 0.088 threshold was set for EPSS v3.",
              "- The blend can only be guaranteed not to be worse than EPSS alone on validation "
              "(w = 0 is one of the options); on the test year it is measured, not guaranteed.",
              "- All settings were chosen on validation; the test year was used once, for this table.",
              ""]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    import sys
    if "--points-only" in sys.argv[1:]:
        points_only()
    else:
        run()
