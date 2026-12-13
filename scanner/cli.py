"""
Scanner CLI — the container entrypoint.

Usage:
  python -m scanner.cli scan [--scope env | --targets 192.168.56.101,...] [--full-ports]
  python -m scanner.cli discover
  python -m scanner.cli verify-audit
  python -m scanner.cli verify-bundles
  python -m scanner.cli show-scope
  python -m scanner.cli clear-results [--all] [--yes]
"""
from __future__ import annotations

import argparse
import json
import sys

from common.config import get_settings, assert_authorized_to_run, AuthorizationError

try:
    from rich.console import Console
    from rich.table import Table
    console = Console()
    _HAVE_RICH = True
except Exception:  # rich is optional; fall back to plain output
    _HAVE_RICH = False

    class _Plain:
        @staticmethod
        def _strip(s):
            import re
            # strip only rich-style tags ([bold], [/green], [bold red]);
            # leave real bracketed content like list reprs untouched
            return re.sub(r"\[/?[a-zA-Z][a-zA-Z0-9 _#]*\]", "", str(s))

        def print(self, *a, **k):
            print(*[self._strip(x) for x in a])

        def print_json(self, data):
            print(data)

    class Table:  # minimal shim
        def __init__(self, title=""):
            self.title, self.cols, self.rows = title, [], []

        def add_column(self, name, **k):
            self.cols.append(name)

        def add_row(self, *vals):
            self.rows.append(vals)

    console = _Plain()


def _cmd_show_scope(_args) -> int:
    from common.scope_store import effective_scope
    s = get_settings()
    sc = effective_scope(force=True)
    console.print("[bold]Authorized scope[/bold]")
    console.print(f"  SOURCE              : {sc['source']}")
    console.print(f"  AUTHORIZED_LAB_ONLY : {s.authorized_lab_only} (.env master switch)")
    console.print(f"  NETWORK AUTHORIZED  : {sc['authorized']}  {sc['note']}")
    console.print(f"  ALLOWED_RANGES      : {[str(n) for n in sc['allowed_ranges']]}")
    from . import netexec_check, nuclei_scan
    console.print(f"  NUCLEI              : {nuclei_scan.binary() or 'not installed (checks skipped)'}")
    console.print(f"  NETEXEC             : {netexec_check.binary() or 'not installed (checks skipped)'}")
    console.print(f"  DENY_HOSTS          : {sc['deny_hosts']}")
    console.print(f"  FORCE_DRY_RUN       : {s.force_dry_run}")
    try:
        assert_authorized_to_run()
        console.print("[green]Authorization gate: PASS[/green]")
    except AuthorizationError as e:
        console.print(f"[red]Authorization gate: FAIL — {e}[/red]")
        return 1
    return 0


def _cmd_discover(_args) -> int:
    from . import discovery
    hosts = discovery.discover()
    table = Table(title="Live hosts")
    table.add_column("IP"); table.add_column("MAC"); table.add_column("Method")
    for h in hosts:
        table.add_row(h.ip, h.mac or "-", h.method)
    if _HAVE_RICH:
        console.print(table)
    else:
        print("IP\tMAC\tMethod")
        for h in hosts:
            print(f"{h.ip}\t{h.mac or '-'}\t{h.method}")
    return 0


def _cmd_scan(args) -> int:
    from . import engine
    targets = None
    if args.targets:
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    try:
        result = engine.run_scan(targets=targets, full_ports=args.full_ports)
    except engine.ScanBusy as e:
        console.print(f"[yellow]{e}[/yellow]")
        return 2
    console.print_json(json.dumps(result["meta"]))
    console.print(f"[bold]Uplink:[/bold] {result['uplink']}")
    for h in result["hosts"]:
        console.print(
            f"  [cyan]{h['ip']}[/cyan] {h.get('os_guess','?')} — "
            f"{len(h['services'])} services, "
            f"{len(h.get('default_creds', []))} default-cred, "
            f"{sum(1 for v in h.get('vulnerabilities', []) if (v.get('source') or 'cve') == 'cve')} CVE, "
            f"{h.get('tool_findings', 0)} Nuclei/NetExec"
            + ("  [red](ROGUE)[/red]" if h.get("is_rogue") else "")
            + ("" if h.get("scan_ok", True) else
               "  [yellow](port scan FAILED / timed out - nothing closed)[/yellow]")
        )
    return 0


def _cmd_verify_bundles(_args) -> int:
    from .uplink import verify_stored_bundles
    r = verify_stored_bundles()
    color = "green" if not r["bad"] else "red"
    console.print(f"[{color}]Stored scan bundles: {r['ok']} of {r['checked']} verified[/{color}]")
    for msg in r["bad"]:
        console.print(f"  [red]{msg}[/red]")
    return 0 if not r["bad"] else 2


def _cmd_clear_results(args) -> int:
    from . import engine
    from .clear_results import NotConfigured, clear_results
    if engine.scan_running():
        console.print("[yellow]A scan is running. Wait for it to finish, then clear.[/yellow]")
        return 2
    what = ("ALL devices and all scan results" if args.all else
            "all scan results (ports, vulnerabilities, TLS, history, scans); devices are kept")
    console.print(f"[bold red]This deletes {what} from the cloud database.[/bold red]")
    console.print("The audit log and the encrypted scan files on this PC are kept.")
    if not args.yes:
        try:
            answer = input("Type DELETE to confirm: ")
        except EOFError:
            answer = ""
        if answer.strip() != "DELETE":
            console.print("Cancelled. Nothing was deleted.")
            return 1
    try:
        deleted = clear_results(keep_devices=not args.all)
    except NotConfigured as e:
        console.print(f"[red]{e}[/red]")
        return 1
    console.print("[green]Cleared.[/green] " + ", ".join(f"{t}: {n}" for t, n in deleted.items()))
    return 0


def _cmd_verify_audit(_args) -> int:
    from common.audit import verify_chain
    ok, n, msg = verify_chain()
    color = "green" if ok else "red"
    console.print(f"[{color}]{msg}[/{color}]")
    return 0 if ok else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scanner", description="Mini-SOAR scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="run a full scan")
    p_scan.add_argument("--scope", choices=["env"], default="env",
                        help="use ALLOWED_RANGES from .env (default)")
    p_scan.add_argument("--targets", help="comma-separated IPs (must be in scope)")
    p_scan.add_argument("--full-ports", action="store_true", help="scan all 65535 ports")
    p_scan.set_defaults(func=_cmd_scan)

    sub.add_parser("discover", help="host discovery only").set_defaults(func=_cmd_discover)
    sub.add_parser("show-scope", help="print scope + auth gate").set_defaults(func=_cmd_show_scope)
    sub.add_parser("verify-audit", help="verify audit hash chain").set_defaults(func=_cmd_verify_audit)
    sub.add_parser("verify-bundles", help="verify the signature of every stored scan bundle"
                   ).set_defaults(func=_cmd_verify_bundles)

    p_clear = sub.add_parser("clear-results", help="delete previous scan results (asks first)")
    p_clear.add_argument("--all", action="store_true", help="also delete the devices")
    p_clear.add_argument("--yes", action="store_true", help="do not ask (tests / scripts)")
    p_clear.set_defaults(func=_cmd_clear_results)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except AuthorizationError as e:
        console.print(f"[red]Refused: {e}[/red]")
        return 1


if __name__ == "__main__":
    sys.exit(main())
