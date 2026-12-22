"""
Port + service + OS detection via nmap (python-nmap wrapper).

For each in-scope live host we run an nmap service/version scan and, when
possible, OS detection. Results are normalized into dataclasses the rest of the
pipeline consumes. CPE strings from nmap feed the offline CVE matcher.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from xml.etree import ElementTree

from common.allowlist import assert_in_scope
from common.audit import log_event
from common import syslog_logger as slog

# A focused default port set keeps lab scans quick; override with full_ports=True
# Every port a later check looks at must be scanned here, otherwise that
# check can never fire (tests/test_v15_fixes.py keeps this list in step with
# netexec_check, tls_check, nuclei_scan and the lab's known risky ports).
DEFAULT_PORTS = (
    "21,22,23,25,53,80,88,110,111,135,139,143,389,443,445,465,512,513,514,587,636,"
    "990,993,995,1099,1433,1524,2049,2121,3268,3269,3306,3389,3632,5061,5432,5900,"
    "5985,5986,6000,6200,6379,6667,8009,8080,8180,8443,8787,9443,27017"
)


@dataclass
class ServiceInfo:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service_name: str = ""
    product: str = ""
    version: str = ""
    cpe: str = ""
    banner: str = ""


@dataclass
class HostScan:
    ip: str
    mac: str | None = None
    hostname: str = ""
    os_guess: str = ""
    os_accuracy: int = 0
    services: list[ServiceInfo] = field(default_factory=list)
    # False = nmap failed / timed out for this host, so "no open ports" is NOT
    # a finding. Re-scan verification must ignore such a host.
    scan_ok: bool = False


def _host_timeout_seconds() -> int:
    """SCAN_HOST_TIMEOUT in .env (seconds per host, default 300, min 60)."""
    try:
        return max(60, int(os.environ.get("SCAN_HOST_TIMEOUT", "300") or 300))
    except ValueError:
        return 300


def _raw_xml(nm):
    """nmap's own XML output of the last scan (python-nmap keeps it), or None."""
    try:
        raw = nm.get_nmap_last_output()
    except Exception:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if not raw:
        return None
    try:
        return ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        return None


def _host_xml(root, ip: str):
    """The <host> element of `ip` in nmap's XML, or None."""
    if root is None:
        return None
    for host in root.iter("host"):
        if any(a.get("addr") == ip for a in host.iter("address")):
            return host
    return None


def _timed_out(host_xml) -> bool:
    """nmap gives up on a slow host (--host-timeout) and still lists it as 'up'
    with no ports. Its XML marks that host timedout="true"; python-nmap does not
    expose the flag, so read it from the raw output."""
    return host_xml is not None and host_xml.get("timedout") == "true"


def _application_cpes(host_xml) -> dict:
    """
    {(protocol, port): first application CPE} from nmap's XML.

    nmap often lists two CPEs for one service, e.g. for OpenSSH on Ubuntu:
        cpe:/a:openbsd:openssh:4.7p1     (the program)
        cpe:/o:linux:linux_kernel        (the operating system)
    python-nmap keeps only the LAST one, so the service would be looked up as
    "linux kernel": wrong CVEs, and the real OpenSSH CVEs never downloaded.
    """
    out: dict = {}
    if host_xml is None:
        return out
    for port in host_xml.iter("port"):
        cpes = [c.text.strip() for c in port.iter("cpe") if c.text]
        app = next((c for c in cpes if c.startswith(("cpe:/a:", "cpe:2.3:a:"))), None)
        if app:
            try:
                out[(port.get("protocol", "tcp"), int(port.get("portid")))] = app
            except (TypeError, ValueError):
                continue
    return out


def _os_from_services(services) -> tuple[str, int]:
    """OS guess from service banners/CPEs when nmap -O is not possible
    (NAT mode). Rough on purpose: 'Linux' / 'Windows' plus a distro hint."""
    text = " ".join(f"{s.product} {s.version} {s.banner} {s.cpe}" for s in services).lower()
    if not text.strip():
        return "", 0
    if "windows" in text or "microsoft" in text:
        return "Microsoft Windows (from service banners)", 60
    for distro in ("ubuntu", "debian", "centos", "red hat", "fedora"):
        if distro in text:
            return f"Linux - {distro.title()} (from service banners)", 60
    if any(k in text for k in ("linux", "unix", "openssh", "apache", "samba", "vsftpd", "postfix")):
        return "Linux / Unix (from service banners)", 50
    return "", 0


def nmap_arguments(full_ports: bool = False, os_detect: bool = True,
                   short_ports: bool = False) -> str:
    """The nmap arguments of a port scan. short_ports=True writes the port list
    as "<N ports>" (for the dashboard's "Tool in use")."""
    if full_ports:
        ports = "-p-"
    elif short_ports:
        ports = f"-p <{len(DEFAULT_PORTS.split(','))} common ports>"
    else:
        ports = f"-p {DEFAULT_PORTS}"
    from common.netmode import is_nat
    nat = is_nat()
    # -sV service/version; -sS SYN; -O OS; -T4 lab-speed; -n no DNS
    # NAT mode (Docker Desktop on Windows): -sT connect scan, no raw -O
    scan_type = "-sT -Pn --unprivileged" if nat else "-sS"
    args = (f"{scan_type} -sV {ports} -T4 -n --max-retries 2 "
            f"--host-timeout {_host_timeout_seconds()}s")
    if os_detect and not nat:
        args += " -O --osscan-guess"
    return args


def command_preview(ip: str, full_ports: bool = False) -> str:
    """The port-scan command as the dashboard shows it."""
    return f"nmap {nmap_arguments(full_ports, short_ports=True)} {ip}"


def scan_host(ip: str, mac: str | None = None, full_ports: bool = False,
              os_detect: bool = True) -> HostScan:
    """Service/version (+OS) scan of a single in-scope host."""
    assert_in_scope(ip)  # hard gate, fails closed
    result = HostScan(ip=ip, mac=mac)

    try:
        from common.netmode import nmap_scanner
        nm = nmap_scanner()
    except Exception as e:
        log_event("engine", "portscan.skip", ip, {"reason": "nmap missing", "error": str(e)[:200]})
        return result

    args = nmap_arguments(full_ports, os_detect)

    slog.send(f"port scan started: {ip}", slog.INFO)
    try:
        nm.scan(hosts=ip, arguments=args)
    except Exception as e:
        log_event("engine", "portscan.error", ip, {"error": str(e)[:200]})
        return result

    if ip not in nm.all_hosts():
        log_event("engine", "portscan.no_answer", ip, {})
        return result
    host_xml = _host_xml(_raw_xml(nm), ip)
    if _timed_out(host_xml):
        log_event("engine", "portscan.timeout", ip,
                  {"host_timeout_sec": _host_timeout_seconds()})
        slog.send(f"port scan TIMED OUT: {ip} (result ignored)", slog.WARNING)
        return result
    result.scan_ok = True

    node = nm[ip]
    hostnames = node.hostnames() or []
    if hostnames:
        result.hostname = hostnames[0].get("name", "")

    # OS detection
    osmatches = node.get("osmatch", []) if hasattr(node, "get") else []
    if osmatches:
        result.os_guess = osmatches[0].get("name", "")
        try:
            result.os_accuracy = int(osmatches[0].get("accuracy", 0))
        except (TypeError, ValueError):
            result.os_accuracy = 0

    # services
    app_cpes = _application_cpes(host_xml)
    for proto in ("tcp", "udp"):
        if proto not in node:
            continue
        for port, pdata in node[proto].items():
            if pdata.get("state") != "open":
                continue
            cpe = pdata.get("cpe", "")
            if isinstance(cpe, list):
                cpe = cpe[0] if cpe else ""
            # the program's CPE, not the operating system's (see _application_cpes)
            cpe = app_cpes.get((proto, int(port)), cpe)
            result.services.append(ServiceInfo(
                port=int(port), protocol=proto, state=pdata.get("state", ""),
                service_name=pdata.get("name", ""),
                product=pdata.get("product", ""),
                version=pdata.get("version", ""),
                cpe=cpe,
                banner=(pdata.get("extrainfo", "") or "").strip(),
            ))

    if not result.os_guess:
        result.os_guess, result.os_accuracy = _os_from_services(result.services)

    log_event("engine", "portscan.finish", ip,
              {"open_ports": [s.port for s in result.services],
               "os": result.os_guess})
    slog.send(f"port scan finished: {ip} ({len(result.services)} open)", slog.NOTICE)
    return result
