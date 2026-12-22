"""
Inputs of the risk score (step E of the ML plan).

A vulnerability (a CVE or tool finding on a service on an asset) is turned into a
fixed list of values. "exploit_likelihood" comes from the exploitation model trained
on real data (NVD + EPSS + CISA KEV, ml/kev_model.py) blended with the EPSS
percentile; the other values are network context, which stays rule-based because no
real labelled data for it exists.
"""
from __future__ import annotations

# ordered feature names — order matters, it is the model's input layout
FEATURE_NAMES = [
    "cvss",              # 0..10
    "exploit_likelihood",  # 0..1  share of the exploit points (calibrated model + EPSS blend;
                           #       EPSS / 0.088 of [3] when no model exists)
    "in_kev",            # 0/1   on CISA KEV
    "has_default_cred",  # 0/1   service accepts a default credential
    "internet_facing",   # 0/1   reachable beyond the lab segment (future use)
    "service_criticality",  # 0..1  (ssh/rdp/db high, misc low)
    "version_confirmed", # 0/1   version range confirmed (vs unconfirmed)
    "asset_exposure",    # 0..1  open-port count normalized
    "rogue_asset",       # 0/1   unauthorized device
]

# reason text attached to a finding whose CVE is on the team's watchlist
WATCHLIST_REASON = "on CVE watchlist"

# human-readable explanations keyed by feature, used in the explainable output
FEATURE_EXPLANATION = {
    "cvss": "How severe it is (CVSS)",
    "exploit_likelihood": "Chance of attack (our model and EPSS)",
    "in_kev": "Already used in real attacks (CISA KEV)",
    "has_default_cred": "Default login accepted on this service",
    "internet_facing": "Reachable from outside the lab",
    "service_criticality": "How important this service is",
    "version_confirmed": "Vulnerable version confirmed",
    "asset_exposure": "Open ports on this machine",
    "rogue_asset": "Unknown device, not approved yet",
}
# wording for a yes/no feature that is "no" on this finding (a feature that is
# "no" adds 0 points and is not listed, except the version discount)
FEATURE_EXPLANATION_ABSENT = {
    "in_kev": "Not on the CISA KEV list",
    "has_default_cred": "No default login on this service",
    "internet_facing": "Not reachable from outside the lab",
    "version_confirmed": "Version not confirmed: score x 0.75",
    "rogue_asset": "Known (approved) device",
}


def explain(name: str, value: float) -> str:
    """Plain-language reason for one feature, worded for its actual value."""
    if name in FEATURE_EXPLANATION_ABSENT and value < 0.5:
        return FEATURE_EXPLANATION_ABSENT[name]
    return FEATURE_EXPLANATION.get(name, name)

# service name -> criticality weight
_CRIT = {
    "ssh": 0.9, "rdp": 1.0, "ms-wbt-server": 1.0, "telnet": 0.95,
    "mysql": 0.9, "postgresql": 0.9, "ms-sql-s": 0.95, "oracle": 0.95,
    "smb": 0.9, "microsoft-ds": 0.9, "netbios-ssn": 0.8, "ftp": 0.7,
    "vnc": 0.9, "rpcbind": 0.6, "http": 0.5, "https": 0.5, "smtp": 0.5,
}


def service_criticality(service_name: str) -> float:
    return _CRIT.get((service_name or "").lower(), 0.3)


def vuln_to_features(v: dict, host: dict | None = None,
                     likelihood: float | None = None) -> list[float]:
    """Map a vuln dict (+ optional host context) to the input values.
    likelihood: exploit likelihood from ml.risk_score.exploit_likelihood(); without
    it the finding's stored value, else its EPSS percentile, is used."""
    host = host or {}
    if likelihood is None:
        likelihood = v.get("exploit_likelihood")
    if likelihood is None:          # EPSS relative to the 0.088 band of Shimizu [3]
        likelihood = min(1.0, float(v.get("epss_score") or 0.0) / 0.088)
    services = host.get("services", [])
    svc_name = ""
    default_cred = False
    for s in services:
        if s.get("port") == v.get("port"):
            svc_name = s.get("service_name", "")
            default_cred = bool(s.get("has_default_cred"))
            break
    exposure = min(len(services) / 20.0, 1.0)
    return [
        float(v.get("cvss_score") or 0.0),
        min(1.0, max(0.0, float(likelihood))),
        1.0 if v.get("in_kev") else 0.0,
        1.0 if default_cred else 0.0,
        1.0 if host.get("internet_facing") else 0.0,
        service_criticality(svc_name),
        1.0 if v.get("confidence") == "version-confirmed" else 0.0,
        exposure,
        1.0 if host.get("is_rogue") else 0.0,
    ]
