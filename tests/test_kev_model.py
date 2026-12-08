"""KEV model: metrics (hand-computed examples)."""
import numpy as np
import pytest

from ml import metrics as m


def test_ap_and_roc_hand_example():
    y, s = [1, 0, 1, 0], [0.9, 0.8, 0.7, 0.1]
    assert m.average_precision(y, s) == pytest.approx((1 + 2 / 3) / 2)   # 0.8333
    assert m.roc_auc(y, s) == pytest.approx(0.75)


def test_all_tied_scores_give_chance_level():
    y, s = [1, 0, 1, 0], [0.5, 0.5, 0.5, 0.5]
    assert m.average_precision(y, s) == pytest.approx(0.5)
    assert m.roc_auc(y, s) == pytest.approx(0.5)


def test_perfect_ranking():
    y, s = [0, 1, 0, 1, 0], [0.1, 0.9, 0.2, 0.8, 0.3]
    assert m.average_precision(y, s) == pytest.approx(1.0)
    assert m.roc_auc(y, s) == pytest.approx(1.0)


def test_metrics_refuse_no_positives():
    with pytest.raises(ValueError):
        m.average_precision([0, 0], [0.1, 0.2])
    with pytest.raises(ValueError):
        m.roc_auc([1, 1], [0.1, 0.2])


def test_coverage_splits_ties_at_the_cut():
    # top 40% = 2 CVEs: the 0.9 one (positive) + 1 of the three 0.5 ones (1 of 3 is positive)
    r = m.coverage_at([1, 0, 1, 0, 0], [0.9, 0.5, 0.5, 0.5, 0.1], 0.4)
    assert r["coverage"] == pytest.approx((1 + 1 / 3) / 2)
    assert r["efficiency"] == pytest.approx((1 + 1 / 3) / 2)


def test_brier_and_calibration_bins():
    assert m.brier([1, 0], [1.0, 0.0]) == 0.0
    assert m.brier([1, 0], [0.5, 0.5]) == pytest.approx(0.25)
    bins = m.calibration_bins([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9], bins=2)
    assert [(b["n"], b["rate"]) for b in bins] == [(2, 0.0), (2, 1.0)]
    assert bins[0]["mean_p"] == pytest.approx(0.15)


def test_bootstrap_is_stratified_paired_and_repeatable():
    rng = np.random.default_rng(1)
    y = np.r_[np.ones(10), np.zeros(90)]
    a, b = rng.random(100), rng.random(100)
    r1 = m.bootstrap(y, {"a": a, "b": b}, lambda yy, ss: yy.sum(), n=20, seed=3)
    assert set(r1["a"]) == {10.0}                      # always 10 positives
    r2 = m.bootstrap(y, {"a": a, "b": b}, m.average_precision, n=20, seed=3)
    r3 = m.bootstrap(y, {"a": a, "b": b}, m.average_precision, n=20, seed=3)
    assert np.array_equal(r2["a"], r3["a"]) and r2["a"].shape == (20,)
    lo, hi = m.ci(r2["a"])
    assert lo <= hi


# ---------------- features + model (needs torch) ----------------

def _row(**kw):
    r = {"epss_percentile": 0.9, "cvss_score": 9.8, "age_days": 99, "cwe": "CWE-787",
         "cvss_v2": 0, "av_network": 1, "av_adjacent": 0, "av_local": 0, "ac_low": 1,
         "pr_none": 1, "pr_low": 0, "ui_none": 1, "scope_changed": 0,
         "conf_high": 1, "integ_high": 1, "avail_high": 1}
    r.update(kw)
    return r


def test_choose_cwes_skips_unknown_and_is_stable():
    km = pytest.importorskip("ml.kev_model")
    cwes = ["CWE-79"] * 3 + ["CWE-89"] * 2 + ["CWE-22"] * 2 + ["NVD-CWE-noinfo"] * 9 + [""] * 9
    assert km.choose_cwes(cwes, k=2) == ["CWE-79", "CWE-22"]      # tie 22 vs 89 -> by name
    assert "NVD-CWE-noinfo" not in km.choose_cwes(cwes, k=10)


def test_encode_full_vector():
    km = pytest.importorskip("ml.kev_model")
    cwes = ["CWE-787", "CWE-79"]
    names = km.feature_names(cwes)
    x = km.encode(_row(), cwes)
    assert len(x) == len(names) == 3 + 12 + 2 + 2
    assert x[:3] == pytest.approx([0.9, 0.98, np.log1p(99)])
    assert x[3:15] == [0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1]
    assert x[15:] == [1, 0, 0, 0]                                  # CWE-787
    assert km.encode(_row(cwe="CWE-20"), cwes)[15:] == [0, 0, 1, 0]          # other
    assert km.encode(_row(cwe="NVD-CWE-noinfo"), cwes)[15:] == [0, 0, 0, 1]  # unknown
    assert km.encode(_row(cwe=""), cwes)[15:] == [0, 0, 0, 1]


def test_scaler_constant_column():
    km = pytest.importorskip("ml.kev_model")
    mu, sd = km.fit_scaler(np.array([[1.0, 5.0], [3.0, 5.0]]))
    assert list(mu) == [2.0, 5.0] and list(sd) == [1.0, 1.0]


def test_save_load_same_predictions(tmp_path):
    km = pytest.importorskip("ml.kev_model")
    import torch
    torch.manual_seed(0)
    cwes = ["CWE-787"]
    n = len(km.feature_names(cwes))
    model = km.KevMLP(n)
    meta = {"features": km.feature_names(cwes), "cwes": cwes, "mean": [0.0] * n,
            "std": [1.0] * n, "hidden": [32, 16], "dropout": 0.2,
            "calib_a": 1.0, "calib_b": -2.0}
    rows = [_row(), _row(cwe="", epss_percentile=0.1, cvss_score=4.3)]
    p1 = km.predict(model, meta, rows)
    km.save(model, meta, tmp_path)
    model2, meta2 = km.load(tmp_path)
    p2 = km.predict(model2, meta2, rows)
    assert np.allclose(p1, p2) and ((p1 > 0) & (p1 < 1)).all()


def test_dropped_feature_and_blend():
    km = pytest.importorskip("ml.kev_model")
    cwes = ["CWE-787"]
    names = km.feature_names(cwes)
    meta = {"features": names, "dropped": ["log_age"]}
    X = np.ones((2, len(names)), dtype=np.float32)
    X = km.drop_columns(X, meta)
    assert (X[:, names.index("log_age")] == 0).all() and X[:, 0].tolist() == [1, 1]
    meta.update(blend_xp=[-1.0, 0.0, 1.0], blend_fp=[0.0, 0.5, 1.0], blend_w=0.0)
    assert km.blend(meta, [0.0], [0.3])[0] == pytest.approx(0.3)      # w = 0: EPSS alone
    meta["blend_w"] = 1.0
    assert km.blend(meta, [0.0, 5.0], [0.3, 0.3]).tolist() == [0.5, 1.0]  # model rank, clipped
    meta["blend_w"] = 0.5
    assert km.blend(meta, [1.0], [0.0])[0] == pytest.approx(0.5)


def test_points_share_and_epss_rule():
    km = pytest.importorskip("ml.kev_model")
    meta = {"points_edges": [0.9, 0.7, 0.5], "points_shares": [1.0, 0.2, 0.1, 0.05]}
    sh = km.points_share(meta, [0.95, 0.9, 0.8, 0.7, 0.6, 0.5, 0.1])
    assert sh.tolist() == [1.0, 1.0, 0.2, 0.2, 0.1, 0.1, 0.05]   # band by band, edge included
    assert km.epss_rule_share([0.0, 0.044, 0.088, 0.9]).tolist() == pytest.approx([0, 0.5, 1, 1])
