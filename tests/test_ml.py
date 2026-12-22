"""Risk score (step E): inputs, formula, exact explanations, grades, exploit model link."""
import numpy as np
import pytest

from ml import features, risk_score
from ml.features import FEATURE_NAMES


def vec(**kw):
    base = dict(cvss=5.0, exploit_likelihood=0.5, in_kev=0, has_default_cred=0,
                internet_facing=0, service_criticality=0.5, version_confirmed=1,
                asset_exposure=0.2, rogue_asset=0)
    base.update(kw)
    return [float(base[n]) for n in FEATURE_NAMES]


def score(**kw):
    return risk_score.formula(vec(**kw))


# ---- inputs ------------------------------------------------------------------
def test_feature_vector_layout(host):
    v = host["vulnerabilities"][1]                       # CVE on port 22 (default cred there)
    f = dict(zip(FEATURE_NAMES, features.vuln_to_features(v, host)))
    assert f["cvss"] == 7.5 and f["in_kev"] == 0.0
    assert f["exploit_likelihood"] == 1.0                # no model value: EPSS 0.10 >= 0.088 of [3]
    assert f["has_default_cred"] == 1.0
    assert f["service_criticality"] == 0.9               # ssh
    assert f["version_confirmed"] == 1.0
    assert f["asset_exposure"] == 4 / 20
    assert f["rogue_asset"] == 0.0
    assert features.vuln_to_features(v, host, 0.25)[1] == 0.25   # given likelihood wins


def test_features_handle_missing_values():
    f = features.vuln_to_features({"cve_id": "X"}, None)
    assert len(f) == len(FEATURE_NAMES) == 9
    assert f[0] == 0.0 and f[1] == 0.0 and f[5] == 0.3   # unknown service -> low criticality


def test_exposure_is_capped(host):
    host["services"] = [{"port": p} for p in range(50)]
    assert features.vuln_to_features({"port": 1}, host)[7] == 1.0


@pytest.mark.parametrize("name,crit", [("ssh", 0.9), ("RDP", 1.0), ("telnet", 0.95),
                                       ("http", 0.5), ("unknown-thing", 0.3), (None, 0.3)])
def test_service_criticality(name, crit):
    assert features.service_criticality(name) == crit


# ---- formula -----------------------------------------------------------------
def test_formula_known_value():
    # 5/10*40 + 25*0.5 + 0.5*8 + 0.2*4 = 20 + 12.5 + 4 + 0.8
    assert score() == pytest.approx(37.3, abs=0.01)


def test_formula_is_bounded():
    assert score(cvss=10, exploit_likelihood=1, in_kev=1, has_default_cred=1, internet_facing=1,
                 service_criticality=1, asset_exposure=1, rogue_asset=1) == 100.0
    assert score(cvss=0, exploit_likelihood=0, service_criticality=0, asset_exposure=0) == 0.0


def test_exploit_signals_raise_the_score():
    base = score()
    assert score(in_kev=1) == pytest.approx(base + 20, abs=0.01)
    assert score(has_default_cred=1) == pytest.approx(base + 18, abs=0.01)
    assert score(exploit_likelihood=0.9) > base and score(cvss=9.8) > base


def test_exploit_points_are_linear_in_the_share():
    assert score(exploit_likelihood=1.0) - score(exploit_likelihood=0.0) == pytest.approx(25, abs=0.01)


def test_epss_rule_without_model():
    # [3]: EPSS 0.088 and above = full exploit points; below it, in proportion
    v = {"epss_score": 0.044}
    assert features.vuln_to_features(v)[1] == pytest.approx(0.5)
    assert features.vuln_to_features({"epss_score": 0.5})[1] == 1.0


def test_unconfirmed_version_is_discounted():
    assert score(version_confirmed=0) == pytest.approx(score() * 0.75, abs=0.01)


def test_kev_low_cvss_outranks_high_cvss_no_exploit():
    """Real exploit data beats CVSS alone."""
    assert score(cvss=6.5, in_kev=1, exploit_likelihood=0.9) > score(cvss=9.0, exploit_likelihood=0.05)


# ---- explanations ------------------------------------------------------------
def test_reasons_are_exact_points():
    s, reasons = risk_score.score_vector(vec(cvss=9.8, in_kev=1, exploit_likelihood=0.9))
    by = {r["feature"]: r["contribution"] for r in reasons}
    assert by == {"cvss": 39.2, "exploit_likelihood": 22.5, "in_kev": 20.0,
                  "service_criticality": 4.0, "asset_exposure": 0.8}
    assert round(sum(by.values()), 1) == s                 # the lines add up to the score
    assert [r["feature"] for r in reasons] == ["cvss", "exploit_likelihood", "in_kev",
                                               "service_criticality", "asset_exposure"]
    assert any("Chance of attack" in r["why"] for r in reasons)


def test_unconfirmed_version_reason():
    s, reasons = risk_score.score_vector(vec(version_confirmed=0))
    vc = [r for r in reasons if r["feature"] == "version_confirmed"][0]
    assert vc["why"] == "Version not confirmed: score x 0.75"
    assert vc["contribution"] == pytest.approx(-37.3 * 0.25, abs=0.1)
    # the other terms are listed at their full points; the discount is taken off once
    assert [r for r in reasons if r["feature"] == "cvss"][0]["contribution"] == 20.0
    assert round(sum(r["contribution"] for r in reasons), 1) == s


@pytest.mark.parametrize("value,grade", [(0, "A"), (19.9, "A"), (20, "B"), (39.9, "B"),
                                         (40, "C"), (59.9, "C"), (60, "D"), (79.9, "D"),
                                         (80, "F"), (100, "F")])
def test_grades(value, grade):
    assert risk_score.grade_from_score(value) == grade


# ---- hosts -------------------------------------------------------------------
def test_score_host_sets_host_risk_to_worst_finding(host):
    risk_score.score_host(host)
    scores = [v["ml_risk_score"] for v in host["vulnerabilities"]]
    assert host["risk_score"] == max(scores)
    assert host["risk_grade"] == risk_score.grade_from_score(max(scores))
    assert scores[0] > scores[1]                          # KEV backdoor above the other CVE
    assert any("KEV" in r for r in host["vulnerabilities"][0]["ml_reasons"])


def test_without_model_the_epss_rule_is_used(host):
    host["vulnerabilities"][1]["epss_score"] = 0.022
    risk_score.score_host(host)
    assert [v["exploit_likelihood"] for v in host["vulnerabilities"]] == [1.0, 0.25]


def test_score_host_keeps_watchlist_reason(host):
    host["vulnerabilities"][0]["ml_reasons"] = ["on CVE watchlist"]
    risk_score.score_host(host)
    assert host["vulnerabilities"][0]["ml_reasons"][0] == "on CVE watchlist"


def test_rescoring_does_not_pile_up_reasons(host):
    risk_score.score_host(host)
    first = list(host["vulnerabilities"][0]["ml_reasons"])
    risk_score.score_host(host)
    assert host["vulnerabilities"][0]["ml_reasons"] == first


def test_host_with_only_default_password_still_has_risk(host):
    host["vulnerabilities"] = []
    risk_score.score_host(host)
    assert host["risk_score"] == 65.0 and host["risk_grade"] == "D"


def test_clean_host_is_grade_a():
    h = {"ip": "192.168.56.9", "services": [{"port": 80, "service_name": "http"}],
         "vulnerabilities": []}
    risk_score.score_host(h)
    assert (h["risk_score"], h["risk_grade"]) == (0.0, "A")


def test_model_status_reports_fallback():
    status = risk_score.model_status()
    assert status["engine"] == "epss-only" and status["trained"] is False


# ---- with a trained exploit model (needs PyTorch) -----------------------------
def test_trained_model_is_used_for_cve_and_tool_findings(host):
    km = pytest.importorskip("ml.kev_model")
    import torch
    torch.manual_seed(0)
    cwes = ["CWE-787"]
    names = km.feature_names(cwes)
    meta = {"features": names, "cwes": cwes, "dropped": ["log_age"], "mean": [0.0] * len(names),
            "std": [1.0] * len(names), "hidden": [32, 16], "dropout": 0.2, "calib_a": 1.0,
            "calib_b": 0.0, "blend_xp": [-5.0, 0.0, 5.0], "blend_fp": [0.0, 0.5, 1.0],
            "blend_w": 0.5, "round": 2, "test_pr_auc": 0.0034,
            "points_edges": [0.999, 0.9], "points_shares": [1.0, 0.3, 0.05]}
    km.save(km.KevMLP(len(names)), meta)                  # into ./data/model of this test folder
    risk_score._load.cache_clear()
    host["vulnerabilities"].append({"cve_id": None, "source": "netexec", "finding_key": "netexec:smbv1-enabled",
                                    "port": 445, "cvss_score": 8.1, "cvss_vector": "",
                                    "epss_percentile": 0.0, "in_kev": False,
                                    "confidence": "version-confirmed"})
    risk_score.score_host(host)
    lk = [v["exploit_likelihood"] for v in host["vulnerabilities"]]
    assert all(0 <= x <= 1 for x in lk)
    assert lk[:2] != [1.0, 1.0]                            # the model changed the EPSS-rule value
    assert host["vulnerabilities"][2]["ml_risk_score"] > 0  # tool finding without a CVE is scored
    st = risk_score.model_status()
    assert st["engine"] == "ml+epss" and st["trained"] and st["metrics"]["blend_w"] == 0.5
    risk_score._load.cache_clear()


# ---- KEV band ("KEV first", Shimizu [3]) ---------------------------------------
def test_confirmed_kev_is_lifted_into_the_top_band():
    s, reasons = risk_score.score_vector(vec(cvss=5.0, in_kev=1, exploit_likelihood=0.0))
    assert s == 80.0                                       # raw 44.8 -> floor 80 (grade F)
    lift = [r for r in reasons if r["feature"] == "kev_band"][0]
    assert lift["contribution"] == pytest.approx(80.0 - 44.8, abs=0.1)
    assert "raised to 80" in lift["why"]
    assert round(sum(r["contribution"] for r in reasons), 1) == s


def test_non_kev_is_kept_below_the_kev_band():
    s, reasons = risk_score.score_vector(vec(cvss=10, exploit_likelihood=1, has_default_cred=1,
                                             service_criticality=1, asset_exposure=1))
    assert s == 79.0                                       # raw 95 -> cap 79
    cap = [r for r in reasons if r["feature"] == "kev_band"][0]
    assert cap["contribution"] < 0 and "limited to 79" in cap["why"]
    assert round(sum(r["contribution"] for r in reasons), 1) == s


def test_unconfirmed_kev_gets_no_lift():
    s, _ = risk_score.score_vector(vec(cvss=5.0, in_kev=1, version_confirmed=0))
    assert s == pytest.approx(min((20 + 12.5 + 20 + 4 + 0.8) * 0.75, 79.0), abs=0.1)


def test_any_confirmed_kev_outranks_any_non_kev():
    worst_kev = risk_score.score_vector(vec(cvss=0, in_kev=1, exploit_likelihood=0,
                                            service_criticality=0, asset_exposure=0))[0]
    best_other = risk_score.score_vector(vec(cvss=10, exploit_likelihood=1, has_default_cred=1,
                                             internet_facing=1, service_criticality=1,
                                             asset_exposure=1, rogue_asset=1))[0]
    assert worst_kev > best_other


# ---- the breakdown always adds up --------------------------------------------------
def test_breakdown_adds_up_for_every_kind_of_finding():
    """Every line at its real points, the unconfirmed discount once, the KEV band
    once: the rounded lines add up to the rounded score (before: the discount was
    taken off twice, so an unconfirmed finding of 31.3 showed reasons of 20.8)."""
    import itertools
    import random
    rnd = random.Random(7)
    checked = 0
    for kev, conf, cred, rogue, net in itertools.product((0, 1), repeat=5):
        for _ in range(40):
            v = vec(cvss=round(rnd.uniform(0, 10), 1), exploit_likelihood=rnd.random(),
                    in_kev=kev, version_confirmed=conf, has_default_cred=cred,
                    rogue_asset=rogue, internet_facing=net,
                    service_criticality=rnd.random(), asset_exposure=rnd.random())
            s, reasons = risk_score.score_vector(v)
            assert s == round(risk_score.kev_band(risk_score.formula(v), bool(kev), bool(conf)), 1)
            assert round(sum(r["contribution"] for r in reasons), 1) == s
            assert all(r["contribution"] != 0 for r in reasons)
            checked += 1
    assert checked == 32 * 40


def test_maximum_of_100_is_its_own_line():
    s, reasons = risk_score.score_vector(vec(cvss=10, exploit_likelihood=1, in_kev=1,
                                             has_default_cred=1, internet_facing=1,
                                             service_criticality=1, asset_exposure=1,
                                             rogue_asset=1))
    assert s == 100.0
    assert reasons[-1]["why"] == "Limited to the maximum of 100"
    assert reasons[-1]["contribution"] == pytest.approx(-27.0)
    assert round(sum(r["contribution"] for r in reasons), 1) == 100.0


def test_unconfirmed_kev_line_says_why():
    s, reasons = risk_score.score_vector(vec(cvss=10, exploit_likelihood=1, in_kev=1,
                                             has_default_cred=1, version_confirmed=0))
    assert s == 79.0
    assert "not confirmed: limited to 79" in reasons[-1]["why"]


def test_all_terms_are_listed_not_only_five():
    s, reasons = risk_score.score_vector(vec(cvss=9.8, exploit_likelihood=1, in_kev=1,
                                             has_default_cred=1, internet_facing=1,
                                             service_criticality=0.9, asset_exposure=1,
                                             rogue_asset=1, version_confirmed=0))
    names = [r["feature"] for r in reasons]
    assert names[:8] == ["cvss", "exploit_likelihood", "in_kev", "has_default_cred",
                         "service_criticality", "internet_facing", "asset_exposure",
                         "rogue_asset"]
    assert "version_confirmed" in names
