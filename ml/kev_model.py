"""
Exploitation model: features from the real dataset + small PyTorch networks.

A dataset row (data/ml/dataset.csv) or a live finding is turned into one fixed vector:
  epss_percentile, cvss/10, log(1 + age_days), 12 CVSS vector parts,
  CWE one-hot (top-K types chosen from the TRAIN rows only) + "other" + "unknown".
Output: probability that CISA adds the CVE to KEV within 12 months (after calibration),
and a final ranking score that blends the model with the EPSS percentile (blend()).
The same encode() is used for training and for live scoring.
"""
from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path

import numpy as np
import torch
from torch import nn

from ml.real_dataset import _VECTOR_KEYS as VECTOR_PARTS

UNKNOWN_CWE = ("", "NVD-CWE-noinfo", "NVD-CWE-Other")
TOP_CWE = 15

MODEL_DIR = Path("data/model")
WEIGHTS = "kev_mlp.pt"
META = "kev_meta.json"


def choose_cwes(train_cwes, k: int = TOP_CWE) -> list[str]:
    """The k most common known CWE types (ties by name, so the list is always the same)."""
    counts = Counter(c for c in train_cwes if c not in UNKNOWN_CWE)
    return [c for c, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:k]]


def feature_names(cwes) -> list[str]:
    return (["epss_percentile", "cvss", "log_age"] + list(VECTOR_PARTS)
            + [f"cwe:{c}" for c in cwes] + ["cwe:other", "cwe:unknown"])


def encode(row: dict, cwes) -> list[float]:
    cwe = row.get("cwe") or ""
    x = [float(row["epss_percentile"]),
         float(row["cvss_score"]) / 10,
         math.log1p(max(0.0, float(row["age_days"])))]
    x += [float(row[k]) for k in VECTOR_PARTS]
    x += [1.0 if cwe == c else 0.0 for c in cwes]
    x += [1.0 if cwe not in UNKNOWN_CWE and cwe not in cwes else 0.0,
          1.0 if cwe in UNKNOWN_CWE else 0.0]
    return x


def fit_scaler(X: np.ndarray):
    """Mean / std from the training rows; a constant column gets std 1 (no division by 0)."""
    mu = X.mean(axis=0)
    sd = X.std(axis=0)
    sd[sd < 1e-6] = 1.0
    return mu, sd


class KevMLP(nn.Module):
    """Small neural network (the proposal's model): inputs -> 32 -> 16 -> 1 logit."""

    def __init__(self, n_in: int, hidden=(32, 16), dropout: float = 0.2):
        super().__init__()
        layers, d = [], n_in
        for h in hidden:
            layers += [nn.Linear(d, h), nn.ReLU(), nn.Dropout(dropout)]
            d = h
        layers.append(nn.Linear(d, 1))
        self.net = nn.Sequential(*layers)

    def forward(self, x):
        return self.net(x).squeeze(-1)


class KevLogReg(nn.Module):
    """Baseline: logistic regression (one linear layer)."""

    def __init__(self, n_in: int):
        super().__init__()
        self.lin = nn.Linear(n_in, 1)

    def forward(self, x):
        return self.lin(x).squeeze(-1)


def drop_columns(X: np.ndarray, meta: dict) -> np.ndarray:
    """Features switched off by the settings search (e.g. log_age) are set to 0 after
    standardizing, i.e. to their training average: same as in training."""
    names = meta["features"]
    for f in meta.get("dropped", []):
        X[:, names.index(f)] = 0.0
    return X


def logits(model: nn.Module, meta: dict, rows) -> np.ndarray:
    X = np.array([encode(r, meta["cwes"]) for r in rows], dtype=np.float32)
    X = (X - np.array(meta["mean"], dtype=np.float32)) / np.array(meta["std"], dtype=np.float32)
    X = drop_columns(X, meta)
    model.eval()
    with torch.no_grad():
        return model(torch.from_numpy(X.astype(np.float32))).numpy().astype(float)


def predict(model: nn.Module, meta: dict, rows) -> np.ndarray:
    """Calibrated probability (Platt scaling fitted on the validation year)."""
    z = logits(model, meta, rows)
    return 1.0 / (1.0 + np.exp(-(meta["calib_a"] * z + meta["calib_b"])))


def ml_percentile(z, meta: dict) -> np.ndarray:
    """Model score -> 0..1 rank, using the score quantiles of the validation year."""
    return np.interp(np.asarray(z, dtype=float), meta["blend_xp"], meta["blend_fp"])


def blend(meta: dict, z, epss_percentile) -> np.ndarray:
    """Final ranking score: w * model rank + (1 - w) * EPSS percentile.
    w was chosen on the validation year (w = 0 means EPSS alone)."""
    w = float(meta["blend_w"])
    return w * ml_percentile(z, meta) + (1 - w) * np.asarray(epss_percentile, dtype=float)


# Shimizu & Hashimoto [3]: EPSS >= 0.088 marks the exploited band; used when no model exists
SHIMIZU_EPSS = 0.088


def points_share(meta: dict, s) -> np.ndarray:
    """Share (0..1) of the exploit points for a blend score s: the real attack rate of the
    band the score falls in (top 1 %, 1-5 %, ...), measured on the validation year and divided
    by the rate of the top 1 % (meta["points_edges"] = lower score edge of each band, highest
    first; meta["points_shares"] = share per band, the last one for everything below)."""
    edges = np.asarray(meta["points_edges"], dtype=float)      # descending
    shares = np.asarray(meta["points_shares"], dtype=float)    # len(edges) + 1
    s = np.asarray(s, dtype=float)
    band = np.searchsorted(-edges, -s, side="left")            # first edge that s reaches
    return np.clip(shares[band], 0.0, 1.0)


def epss_rule_share(epss) -> np.ndarray:
    """Fallback without the model: EPSS probability relative to the 0.088 band of [3]."""
    return np.clip(np.asarray(epss, dtype=float) / SHIMIZU_EPSS, 0.0, 1.0)


def save(model: nn.Module, meta: dict, d: Path = MODEL_DIR) -> None:
    d.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), d / WEIGHTS)
    (d / META).write_text(json.dumps(meta, indent=2), encoding="utf-8")


def load(d: Path = MODEL_DIR):
    meta = json.loads((d / META).read_text(encoding="utf-8"))
    model = KevMLP(len(meta["features"]), tuple(meta["hidden"]), meta["dropout"])
    # weights_only: the file is read as numbers only, no code is run from it
    model.load_state_dict(torch.load(d / WEIGHTS, map_location="cpu", weights_only=True))
    model.eval()
    return model, meta
