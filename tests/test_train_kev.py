"""Training script: runs end to end on a small made-up dataset (test only), choices use no test data."""
import csv
import json

import numpy as np
import pytest

torch = pytest.importorskip("torch")
from ml import kev_model as km          # noqa: E402
from ml import real_dataset as rd       # noqa: E402
from ml import train_kev as tk          # noqa: E402


def _fake_dataset(path, n_per_split=600, seed=0):
    """Small test-only CSV in the real column layout; positives get higher EPSS / CVSS."""
    rng = np.random.default_rng(seed)
    cwes = ["CWE-79", "CWE-89", "CWE-787", "NVD-CWE-noinfo", ""]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rd.COLUMNS)
        w.writeheader()
        for split, n in (("train", 2 * n_per_split), ("val", n_per_split), ("test", n_per_split)):
            for i in range(n):
                y = int(i % 20 == 0)
                snap = {"train": ("2022-03-01", "2023-03-01")[i % 2], "val": "2025-03-01",
                        "test": "2026-03-01"}[split]
                row = {"snapshot": snap, "split": split, "cve_id": f"CVE-{split}-{i}",
                       "label": y, "published": "2021-01-01",
                       "age_days": int(rng.integers(1, 2000)),
                       "epss": round(float(rng.random() * (0.5 + y)), 5),
                       "epss_percentile": round(float(min(1.0, rng.random() * 0.7 + 0.3 * y)), 5),
                       "cvss_score": round(float(min(10.0, rng.random() * 7 + 3 * y)), 1),
                       "cwe": cwes[i % len(cwes)]}
                row.update({k: int(rng.random() < 0.5) for k in km.VECTOR_PARTS})
                w.writerow(row)


@pytest.fixture
def small(monkeypatch):
    monkeypatch.setattr(tk, "GRID_CWE", (2,))
    monkeypatch.setattr(tk, "GRID_AGE", (True, False))
    monkeypatch.setattr(tk, "GRID_BALANCE", (False, True))
    monkeypatch.setattr(tk, "SELECT_SEEDS", (1,))
    monkeypatch.setattr(tk, "FINAL_SEEDS", (1, 2, 3))
    monkeypatch.setattr(tk, "MAX_EPOCHS", 3)
    monkeypatch.setattr(tk, "BOOTSTRAP_N", 20)


def test_run_end_to_end_and_test_split_not_used_for_choices(tmp_path, small, monkeypatch):
    data = tmp_path / "d.csv"
    _fake_dataset(data)
    seen = []
    real_select = tk.select

    def spy(trval):
        seen.append(set(trval))
        return real_select(trval)
    monkeypatch.setattr(tk, "select", spy)
    r = tk.run(data, tmp_path / "model", tmp_path / "res.json", tmp_path / "res.md",
               tmp_path / "scores.npz")
    assert seen == [{"train", "val"}]                          # selection never sees test
    for f in ("model/kev_mlp.pt", "model/kev_meta.json", "res.json", "res.md", "scores.npz"):
        assert (tmp_path / f).exists()
    assert set(r["test"]) == {"blend", "mlp", "logreg", "epss_only", "cvss_only", "shimizu_rule"}
    assert len(r["selection"]) == 4 and r["test_window"] == ["2026-03-01", "2026-11-01"]
    assert r["blend"]["w"] in tk.BLEND_W
    meta = json.loads((tmp_path / "model" / "kev_meta.json").read_text(encoding="utf-8"))
    assert {"points_edges", "points_shares", "points_table"} <= set(meta)
    assert meta["points_shares"][0] == 1.0
    assert all(a >= b for a, b in zip(meta["points_shares"], meta["points_shares"][1:]))
    assert sum(b["rows"] for b in meta["points_table"]) == 600     # every validation row, once
    for m in r["test"].values():
        assert 0 <= m["pr_auc"] <= 1 and m["pr_auc_ci"][0] <= m["pr_auc_ci"][1]
    assert r["chosen_seed"] in (1, 2, 3) and len(r["mlp_seeds"]) == 3
    json.loads((tmp_path / "res.json").read_text(encoding="utf-8"))
    md = (tmp_path / "res.md").read_text(encoding="utf-8")
    assert "## Test 2026-03-01 to 2026-11-01" in md and "Shimizu" in md and "Round 1" in md
    # saved model loads and gives probabilities for a live-style row
    model, meta = km.load(tmp_path / "model")
    row = {"epss_percentile": 0.9, "cvss_score": 9.8, "age_days": 30, "cwe": "CWE-79",
           **{k: 1 for k in km.VECTOR_PARTS}}
    p = km.predict(model, meta, [row])
    assert 0 < p[0] < 1
    z = km.logits(model, meta, [row])
    assert 0 <= km.blend(meta, z, [0.9])[0] <= 1


def test_pick_uses_relative_tie_rule():
    t = lambda k, age, bal, v: {"top_cwe": k, "use_age": age, "balance": bal, "val_pr_auc": v}
    trials = [t(25, True, True, 0.0100), t(10, True, False, 0.0095), t(10, False, False, 0.0092),
              t(15, False, False, 0.0050)]
    assert tk.pick(trials) == trials[2]                         # within 10 %: simplest
    trials[0]["val_pr_auc"] = 0.0200
    assert tk.pick(trials) == trials[0]                         # clear winner


def test_pick_blend_prefers_more_epss_on_ties():
    curve = [{"w": 0.0, "val_pr_auc": 0.0095}, {"w": 0.5, "val_pr_auc": 0.0100},
             {"w": 1.0, "val_pr_auc": 0.0040}]
    assert tk.pick_blend(curve)["w"] == 0.0                     # 0.0095 is within 10 % of 0.0100
    curve[1]["val_pr_auc"] = 0.0200
    assert tk.pick_blend(curve)["w"] == 0.5


def test_isotonic_pools_a_rising_tail():
    # the real 2025 table: 10-25 %, 25-50 % and 50-100 % rise, so they are pooled
    rates = [0.465, 0.103, 0.052, 0.024, 0.025, 0.030]
    rows = [1936, 7744, 9680, 29041, 48401, 96801]
    out = tk.isotonic_down(rates, rows)
    assert out[:3] == rates[:3]
    pooled = (0.024 * 29041 + 0.025 * 48401 + 0.030 * 96801) / (29041 + 48401 + 96801)
    assert out[3:] == pytest.approx([pooled] * 3)
    assert all(a >= b for a, b in zip(out, out[1:]))


def test_fit_points_bands_and_shares():
    s = np.linspace(1, 0, 1000)                  # already sorted, highest first
    y = np.zeros(1000)
    y[[0, 5]] = 1                                # 2 attacks in the top 1 %
    y[[20, 600]] = 1                             # 1 in 1-5 %, 1 in 50-100 %
    p = tk.fit_points(s, y)
    assert [t["attacks"] for t in p["points_table"]] == [2, 1, 0, 0, 0, 1]
    assert p["points_shares"][0] == 1.0 and len(p["points_edges"]) == 5
    assert all(a >= b for a, b in zip(p["points_shares"], p["points_shares"][1:]))


def test_year_weights_equal_total_per_year():
    w = tk.year_weights(["2022"] * 3 + ["2023"])
    assert w[:3].sum() == pytest.approx(w[3]) and w.mean() == pytest.approx(1.0)


def test_missing_positives_is_refused(tmp_path):
    data = tmp_path / "d.csv"
    with open(data, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rd.COLUMNS)
        w.writeheader()
        base = {k: 0 for k in rd.COLUMNS}
        for split in ("train", "val", "test"):
            w.writerow(dict(base, split=split, cve_id="CVE-1", cwe="", label=0))
    with pytest.raises(RuntimeError, match="no positives"):
        tk.load(data)
