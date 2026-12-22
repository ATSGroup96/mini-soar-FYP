"""
Offline CVE matching.

Given a scanned host's services (product/version/CPE from nmap), find candidate
CVEs in the local SQLite store and enrich each with EPSS probability and CISA
KEV status. Also raises a watchlist hit when a matched CVE is on the team's
cve_watchlist (checked against the cloud table when available).

Matching strategy (offline, best-effort):
  1. normalize product name from nmap (e.g. "OpenSSH" -> "openssh")
  2. find cpe_match rows with the same product
  3. if a version is known, keep CVEs whose version range contains it;
     if unknown, keep as "version-unconfirmed" candidates (lower confidence)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from common.db import get_intel_db, get_service_client
from ml.features import WATCHLIST_REASON

from .impact import cve_impact


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


_VERSION = re.compile(r"^\D*(\d+(?:\.\d+)*)(.*)$")


def _ver_key(version: str | None):
    """
    Comparable form of a version string, or None when there is no number in it.

      "2.3.4"   -> ((2, 3, 4), 0)
      "2.4.0"   -> ((2, 4), 0)        trailing zeros dropped, so 2.4 == 2.4.0
      "4.7p1"   -> ((4, 7), 0)        OpenSSH "portable" tag is not a new version
      "1.0.2k"  -> ((1, 0, 2), 11)    a single letter is a patch level (a < b < ...)
    """
    m = _VERSION.match((version or "").strip())
    if not m:
        return None
    core = tuple(int(x) for x in m.group(1).split("."))
    while len(core) > 1 and core[-1] == 0:
        core = core[:-1]
    suffix = m.group(2).strip().lower()
    letter = ord(suffix) - ord("a") + 1 if len(suffix) == 1 and suffix.isalpha() else 0
    return core, letter


_TOP = 10 ** 9          # "any number" for the X in "4.X"
_WILD = re.compile(r"^\D*(\d+(?:\.\d+)*)\.[xX*](?:\.[xX*])*$")


def _bound(version: str, upper: bool):
    """Key of one end of a host version that may hold a wildcard ("4.X")."""
    v = (version or "").strip()
    m = _WILD.match(v)
    if m:
        core = tuple(int(x) for x in m.group(1).split("."))
        return (core + (_TOP,), 0) if upper else (core, 0)
    return _ver_key(v)


def _host_interval(version: str | None):
    """
    The versions a host may run, as (low, high) keys, or None when unknown.

    nmap does not always know the exact version. It then reports a range or a
    wildcard, and treating that as one exact version gave wrong "confirmed"
    matches (Samba "3.X - 4.X" was read as 3, PostgreSQL "8.3.0 - 8.3.7" as 8.3):

      "2.3.4"           -> (2.3.4, 2.3.4)   exact
      "8.3.0 - 8.3.7"   -> (8.3, 8.3.7)
      "3.X - 4.X"       -> (3, 4.<any>)
      "4.X"             -> (4, 4.<any>)
    """
    v = (version or "").strip()
    if not v:
        return None
    if " - " in v:
        lo_s, hi_s = (p.strip() for p in v.split(" - ", 1))
        lo, hi = _bound(lo_s, False), _bound(hi_s, True)
        if lo is None or hi is None:
            return None
        return (lo, hi) if lo <= hi else (hi, lo)
    if _WILD.match(v):
        return _bound(v, False), _bound(v, True)
    k = _ver_key(v)
    return None if k is None else (k, k)


def _in_range(version: str, start: str | None, end: str | None, exact: str | None,
              start_excl: bool = False, end_excl: bool = False) -> bool | None:
    """
    Is `version` inside this CVE's affected versions?
      True  - every version the host may run is affected (confirmed)
      False - none is (the CVE does not apply)
      None  - unknown version, or a host version RANGE that is only partly
              affected (a candidate, shown as "version-unconfirmed")
    """
    iv = _host_interval(version)
    if iv is None:
        return None
    lo, hi = iv
    if exact and exact not in ("*", "-"):
        ek = _ver_key(exact)
        if ek is None:
            return False
        if lo == hi:
            # NVD keeps a patch letter either in the version ("1.0.2k") or in the
            # separate update field ("5.0.51" + "a"); in the second case only the
            # numbers can be compared
            return lo[0] == ek[0] and (ek[1] == 0 or ek[1] == lo[1])
        return None if lo <= ek <= hi else False

    def affected(k) -> bool:
        if start:
            sk = _ver_key(start)
            if sk is not None and (k <= sk if start_excl else k < sk):
                return False
        if end:
            ek = _ver_key(end)
            if ek is not None and (k >= ek if end_excl else k > ek):
                return False
        return True

    if lo == hi:
        return affected(lo)
    lo_in, hi_in = affected(lo), affected(hi)
    if lo_in and hi_in:
        return True                       # the whole host range is affected
    sk = _ver_key(start) if start else None
    ek = _ver_key(end) if end else None
    disjoint = (ek is not None and (lo >= ek if end_excl else lo > ek)) or \
               (sk is not None and (hi <= sk if start_excl else hi < sk))
    return False if disjoint else None


def _other_branch(version: str, start: str | None, end: str | None) -> bool:
    """
    NVD often records a range as only "up to X.Y.Z" even when the flaw exists
    only in the X.Y branch (e.g. Apache 2.4 CVEs listed as <= 2.4.48 with no
    lower bound). A host on an older branch (Apache 2.2.8) technically falls in
    that range but is usually NOT affected. When a range has an upper bound and
    no lower bound, and the host's major.minor branch is older than the bound's
    branch, treat the match as unconfirmed (shown, but with lower confidence)
    instead of confirmed.
    """
    if start or not end:
        return False
    iv, ek = _host_interval(version), _ver_key(end)
    if iv is None or ek is None:
        return False
    vk = iv[1]                 # a version span: its newest possible version
    branch = lambda core: (core + (0, 0))[:2]      # noqa: E731  major.minor
    return branch(vk[0]) < branch(ek[0])


@dataclass
class VulnMatch:
    cve_id: str
    cvss_score: float | None
    cvss_vector: str | None
    severity: str | None
    epss_score: float | None
    epss_percentile: float | None
    in_kev: bool
    kev_due_date: str | None
    description: str
    port: int
    product: str
    version: str
    confidence: str = "version-confirmed"
    impact: str = ""            # what an attacker can do (intel/impact.py)
    evidence: str = ""          # what nmap saw (filled in by match_host)
    on_watchlist: bool = False
    ml_risk_score: float | None = None
    ml_reasons: list = field(default_factory=list)


def _watchlist_cves() -> set[str]:
    client = get_service_client()
    if not client:
        return set()
    try:
        rows = client.table("cve_watchlist").select("cve_id").execute().data
        return {r["cve_id"] for r in rows}
    except Exception:
        return set()


# nmap display name -> the product name used below
PRODUCT_ALIASES = {"distccd": "distcc"}
# products whose nmap "version" is a protocol version, not the software release
# (distccd reports "v1"): matched as version unknown
PROTOCOL_VERSION_ONLY = {"distcc"}
# NVD files some CVEs under another project's CPE, so a product lookup can never
# find them: distcc's remote-execution flaw CVE-2004-2687 is recorded as
# "samba:samba <= 2.18.3" (distcc is hosted by the Samba project). These are
# attached by name, as candidates (version-unconfirmed). The CVE record comes
# with the Samba CVEs (`run.bat update` after a scan that found Samba).
KNOWN_PRODUCT_CVES = {"distcc": ("CVE-2004-2687",)}


def match_service(conn, product: str, version: str, port: int,
                  watch: set[str]) -> list[VulnMatch]:
    prod = _norm(product)
    prod = PRODUCT_ALIASES.get(prod, prod)
    if not prod:
        return []
    if prod in PROTOCOL_VERSION_ONLY and re.fullmatch(r"v?\d+", (version or "").strip()):
        version = ""
    known = KNOWN_PRODUCT_CVES.get(prod, ())
    extra = conn.execute(
        "select cve_id,cvss_score,cvss_vector,severity,description,"
        "null version_start,null version_end,null version_exact,"
        "0 version_start_excl,0 version_end_excl from cves where cve_id in (%s)"
        % ",".join("?" * len(known)), known).fetchall() if known else []
    rows = conn.execute(
        "select distinct c.cve_id,c.cvss_score,c.cvss_vector,c.severity,"
        "c.description,m.version_start,m.version_end,m.version_exact,"
        "m.version_start_excl,m.version_end_excl "
        "from cpe_match m join cves c on c.cve_id=m.cve_id "
        "where replace(replace(lower(m.product),'_',''),'-','')=?",
        (prod,)).fetchall() + list(extra)

    matches: list[VulnMatch] = []
    for r in rows:
        inside = _in_range(version, r["version_start"], r["version_end"],
                           r["version_exact"], bool(r["version_start_excl"]),
                           bool(r["version_end_excl"]))
        if inside is False:
            continue  # known version is outside this CVE's affected range
        # unknown version -> a candidate only; a missing lower bound on another
        # branch -> also only a candidate
        confirmed = bool(inside) and not _other_branch(
            version, r["version_start"], r["version_end"])
        epss = conn.execute("select epss,percentile from epss where cve_id=?",
                            (r["cve_id"],)).fetchone()
        kev = conn.execute("select due_date from kev where cve_id=?",
                           (r["cve_id"],)).fetchone()
        matches.append(VulnMatch(
            cve_id=r["cve_id"], cvss_score=r["cvss_score"],
            cvss_vector=r["cvss_vector"], severity=r["severity"],
            epss_score=(epss["epss"] if epss else None),
            epss_percentile=(epss["percentile"] if epss else None),
            in_kev=bool(kev), kev_due_date=(kev["due_date"] if kev else None),
            description=r["description"] or "", port=port,
            product=product, version=version,
            confidence=("version-confirmed" if confirmed else "version-unconfirmed"),
            impact=cve_impact(r["description"], r["cvss_vector"]),
        ))
    # de-dupe by cve_id keeping confirmed over unconfirmed
    best: dict[str, VulnMatch] = {}
    for m in matches:
        cur = best.get(m.cve_id)
        if not cur or (m.confidence == "version-confirmed"
                       and cur.confidence != "version-confirmed"):
            best[m.cve_id] = m
    result = list(best.values())
    for m in result:
        if m.cve_id in watch:
            m.on_watchlist = True
            m.ml_reasons.append(WATCHLIST_REASON)
    return result


def service_identity(svc: dict) -> tuple[str, str]:
    """
    (product, version) to look a service up with.

    An APPLICATION CPE from nmap (cpe:/a:apache:http_server:2.2.8) is preferred:
    its product name is the one NVD uses, unlike the display name. An operating
    system or hardware CPE (cpe:/o:linux:linux_kernel) describes the machine,
    not the program on the port, so it is ignored and the display name is used.
    """
    product = svc.get("product") or svc.get("service_name") or ""
    version = svc.get("version") or ""
    cpe = (svc.get("cpe") or "").strip()
    parts: list[str] = []
    if cpe.startswith("cpe:/a:"):
        parts = cpe[len("cpe:/"):].split(":")          # a, vendor, product, version
    elif cpe.startswith("cpe:2.3:a:"):
        parts = cpe[len("cpe:2.3:"):].split(":")
    if len(parts) > 2 and parts[2]:
        product = parts[2]
    if len(parts) > 3 and parts[3] not in ("", "*", "-") and not version:
        version = parts[3]
    return product, version


def evidence(svc: dict, m: VulnMatch) -> str:
    """The proof of a CVE match: what nmap saw on the port, and how sure the
    version match is."""
    soft = " ".join(str(x) for x in (svc.get("product"), svc.get("version")) if x)
    seen = " ".join(str(x) for x in (f"{svc.get('port')}/{svc.get('protocol') or 'tcp'}", "open",
                                     svc.get("service_name"), soft) if x)
    if m.confidence == "version-confirmed":
        why = f"Version {m.version} is inside the range that NVD lists for {m.cve_id}."
    elif m.version:
        why = (f"Nmap saw version {m.version}, but it could not be confirmed that this "
               f"version is affected by {m.cve_id}. Check the machine before fixing.")
    else:
        why = (f"Nmap did not report a version, so {m.cve_id} is only a possible match. "
               f"Check the machine before fixing.")
    cpe = f"\nCPE: {svc['cpe']}" if svc.get("cpe") else ""
    return f"Nmap saw: {seen}\n{why}{cpe}"[:1000]


def match_host(host_result: dict) -> list[dict]:
    """Match every service on a host; returns a list of vuln dicts."""
    conn = get_intel_db()
    watch = _watchlist_cves()
    out: list[dict] = []
    try:
        for svc in host_result.get("services", []):
            product, version = service_identity(svc)
            seen = {o["cve_id"] for o in out if o.get("port") == svc.get("port")}
            for m in match_service(conn, product, version, svc.get("port"), watch):
                if m.cve_id not in seen:
                    m.evidence = evidence(svc, m)
                    out.append(vars(m))
    finally:
        conn.close()
    # sort: KEV first, then EPSS, then CVSS
    out.sort(key=lambda v: (v["in_kev"], v["epss_score"] or 0,
                            v["cvss_score"] or 0), reverse=True)
    return out
