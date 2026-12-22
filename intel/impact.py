"""
"What an attacker can do": one short, plain line for every finding.

The official CVE text is long and technical. The dashboard and the report show
this line instead (the full text stays in "What it is").

  CVE match       rules on the NVD description (first rule that fits), then on
                  the CVSS vector (what is lost: confidentiality, integrity,
                  availability), then the first sentence of the description;
                  the CVSS vector also says from where (network, local) and
                  whether a login is needed
  Nuclei          default login, admin page, missing login, exposure ... from
                  the template's tags; a template for a CVE uses the CVE rules
  NetExec         a fixed line per check

Only plain text in, plain text out: no network, no database.
"""
from __future__ import annotations

import re

# (pattern on the lowercase description, line, how the "from where" part is added)
#   "full"  : from the network, without a login / after logging in ...
#   "where" : only from where (the line itself is about the login)
#   "none"  : nothing added
_CVE_RULES: list[tuple[str, str, str]] = [
    (r"\bbackdoor", "Open a hidden backdoor into the machine", "full"),
    (r"remote code execution|code execution|execut\w* (?:of )?(?:arbitrary|remote|malicious|"
     r"their own|own|os|shell|system) ?(?:code|commands?|programs?|scripts?)|"
     r"execute arbitrary|command injection|arbitrary (?:os |shell )?commands?",
     "Run their own code on the machine", "full"),
    (r"sql injection", "Read or change the database (SQL injection)", "full"),
    (r"authentication bypass|bypass\w*(?: the)? (?:authentication|authorization|login|"
     r"password|access control)|log ?in without (?:a )?password",
     "Get past the login", "where"),
    (r"privilege escalation|gain (?:root|elevated|higher|additional) privileges|"
     r"elevat\w* (?:of )?privileges?|obtain (?:root|elevated) privileges|gain privileges",
     "Gain higher rights on the machine", "full"),
    (r"directory traversal|path traversal|read arbitrary files|arbitrary file read",
     "Read files they should not see", "full"),
    (r"(?:upload|write|copy|create|overwrite|modify) arbitrary files|"
     r"arbitrary file (?:upload|write|copy|creation|overwrite)",
     "Change or plant files on the machine", "full"),
    (r"cross-site scripting|\bxss\b", "Run scripts in a visitor's web browser", "none"),
    (r"cross-site request forgery|\bcsrf\b",
     "Make a logged-in user do things without knowing", "none"),
    (r"man-in-the-middle|\bspoof|session hijack|plaintext injection|"
     r"insert (?:data|text|content)|inject (?:data|content|text)",
     "Tamper with traffic between users and the service", "none"),
    (r"buffer overflow|heap overflow|stack overflow|memory corruption|use-after-free|"
     r"out-of-bounds write|double free",
     "Crash the service, and maybe run code", "full"),
    (r"denial of service|\bcrash|daemon exit|\bhang\b|resource exhaustion|"
     r"consume (?:all )?(?:memory|cpu|resources)|infinite loop",
     "Crash or freeze the service", "full"),
    (r"information disclosure|sensitive information|obtain sensitive|read sensitive|"
     r"(?:obtain|read|disclos\w*|leak\w*|expos\w*) (?:private|confidential|sensitive)|"
     r"obtain (?:potentially )?sensitive",
     "Read private information", "full"),
]

# NetExec: one line per check (scanner/netexec_check.py, ml/finding_map.NETEXEC_CHECKS)
NETEXEC_IMPACT = {
    "netexec:smbv1-enabled": "Attack the old SMBv1 file-sharing protocol (as WannaCry did)",
    "netexec:smb-signing-not-required": "Pass a stolen login on to other machines (NTLM relay)",
    "netexec:smb-null-session": "Log in to file sharing without a password",
    "netexec:smb-anonymous-share-read": "Read shared files without a password",
    "netexec:smb-anonymous-share-write": "Change or plant files without a password",
    "netexec:rdp-nla-disabled": "Reach the remote desktop before logging in",
    "netexec:winrm-http": "Read remote-management traffic, because it is not encrypted",
}

# Nuclei: from the template's tags, first that fits
_NUCLEI_TAGS = [
    ("default-login", "Log in with a factory password"),
    ("unauth", "Use the service without a login"),
    ("panel", "Reach an admin page from the network"),
    ("exposure", "Read information that should be private"),
    ("misconfig", "Use an unsafe setting of the service"),
]


def _vector(vector: str | None) -> dict:
    """'CVSS:3.1/AV:N/AC:L/PR:N/...' (or a v2 vector) -> {'AV': 'N', ...}."""
    out: dict = {}
    for part in (vector or "").split("/"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().upper()] = v.strip().upper()
    return out


def _from_where(vec: dict, how: str) -> str:
    """ ' from the network, without a login' ... from the CVSS vector."""
    if how == "none":
        return ""
    where = {"N": " from the network", "A": " from the local network",
             "L": " with access to the machine itself", "P": " with physical access"}.get(
        vec.get("AV", ""), "")
    if how == "where" or not where:
        return where
    login = vec.get("PR") or vec.get("AU")          # v3: PR (none/low/high); v2: Au
    if login == "N":
        return where + ", without a login"
    if login in ("L", "H", "S", "M"):
        return where + ", after logging in"
    return where


def _from_vector(vec: dict) -> str:
    """What is lost (confidentiality, integrity, availability), when no rule on
    the text fits. v3 uses H / L / N, v2 uses C (complete) / P (partial) / N."""
    level = lambda x: 2 if x in ("H", "C") else 1 if x in ("L", "P") else 0   # noqa: E731
    c, i, a = level(vec.get("C")), level(vec.get("I")), level(vec.get("A"))
    if c == i == a == 2:
        return "Take full control of the service"
    parts = []
    if c:
        parts.append("read private information" if c == 2 else "read some private information")
    if i:
        parts.append("change data" if i == 2 else "change some data")
    if a:
        parts.append("crash the service" if a == 2 else "slow down the service")
    if not parts:
        return ""
    line = parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " or " + parts[-1]
    return line[0].upper() + line[1:]


def first_sentence(text: str, limit: int = 120) -> str:
    """The first sentence of a description, cut at a word if it is long."""
    text = " ".join((text or "").split())
    if not text:
        return ""
    m = re.match(r"(.+?[.!?])(?:\s|$)", text)
    s = m.group(1) if m else text
    if len(s) > limit:
        s = s[:limit].rsplit(" ", 1)[0].rstrip(",;:") + " ..."
    return s


def cve_impact(description: str | None, vector: str | None) -> str:
    """The line for a CVE: text rules, then the vector, then the first sentence."""
    text = (description or "").lower()
    vec = _vector(vector)
    for pattern, line, how in _CVE_RULES:
        if re.search(pattern, text):
            return line + _from_where(vec, how)
    line = _from_vector(vec)
    if line:
        return line + _from_where(vec, "full")
    return first_sentence(description or "")


def impact(v: dict) -> str:
    """The "what an attacker can do" line of one finding (a vuln dict)."""
    source = (v.get("source") or "cve").lower()
    key = v.get("finding_key") or ""
    if source == "netexec":
        return NETEXEC_IMPACT.get(key) or first_sentence(v.get("description") or "")
    if source == "nuclei":
        tags = {str(t).lower() for t in (v.get("tags") or [])}
        if "default-login" in tags or v.get("default_login"):
            return "Log in with a factory password"
        if v.get("cve_id"):
            line = cve_impact(v.get("description"), v.get("cvss_vector"))
            if line:
                return line
        for tag, line in _NUCLEI_TAGS:
            if tag in tags:
                return line
        return first_sentence(v.get("description") or "") or str(v.get("title") or "")
    return cve_impact(v.get("description"), v.get("cvss_vector"))
