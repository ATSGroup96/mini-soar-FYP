"""
Clear previous scan results from the cloud database (Supabase), so that a new
scan fills the dashboard from zero - for example right before a live demo.

Deleted : vulnerabilities (CVE / Nuclei / NetExec), services (ports), TLS
          certificates, change history, risk history and the list of scans.
Kept    : the devices (assets) and their approval - only their risk score is
          emptied - unless keep_devices=False; users, the watch-list and the
          scope settings; the local audit log (a "results.clear" entry is
          added) and the encrypted scan files in data/offline_results.

Run only from the engine PC:  run.bat clear-results  [all]
"""
from __future__ import annotations

from common.audit import log_event
from common.db import get_service_client

# children first; every one of these tables has a uuid primary key
RESULT_TABLES = ("vulnerabilities", "tls_certs", "services",
                 "asset_changes", "risk_history", "scans")
_NO_ID = "00000000-0000-0000-0000-000000000000"   # matches every real row in a neq filter


class NotConfigured(RuntimeError):
    """Supabase is not configured: there is nothing to clear."""


def clear_results(keep_devices: bool = True) -> dict:
    """Delete the stored scan results. Returns {table: rows deleted}."""
    client = get_service_client()
    if client is None:
        raise NotConfigured("Supabase is not configured (.env)")
    deleted: dict[str, int] = {}
    for table in RESULT_TABLES:
        # the API refuses a delete without a filter; "id is not the zero id" keeps every row
        res = client.table(table).delete().neq("id", _NO_ID).execute()
        deleted[table] = len(res.data or [])
    if keep_devices:
        res = (client.table("assets").update({"risk_score": None, "risk_grade": None})
               .neq("id", _NO_ID).execute())
        deleted["assets"] = 0
    else:
        res = client.table("assets").delete().neq("id", _NO_ID).execute()
        deleted["assets"] = len(res.data or [])
    log_event("cli", "results.clear", "", {"keep_devices": keep_devices, "deleted": deleted})
    return deleted
