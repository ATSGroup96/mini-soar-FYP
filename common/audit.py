"""
Tamper-evident audit log (hash chain).

Each entry stores curr_hash = SHA256(prev_hash || canonical(entry)). Any later
edit/deletion of a row breaks every subsequent hash, which `verify_chain()`
detects. Entries are written locally (append-only JSONL) and, when a cloud DB
is configured, mirrored to public.audit_log.

Deleting the LAST entries leaves a chain that is still valid on its own. Two
anchors catch that: audit/head.json (count + hash of the newest entry, written
with every entry) and the cloud mirror (its newest hashes must exist locally,
`verify_against_cloud()`).
"""
from __future__ import annotations

import os
import json
import time
import hashlib
from pathlib import Path

from .filelock import file_lock   # fcntl on Linux, msvcrt on Windows

_AUDIT_DIR = Path(os.environ.get("AUDIT_DIR", "./audit"))
_AUDIT_FILE = _AUDIT_DIR / "audit_chain.jsonl"
_HEAD_FILE = _AUDIT_DIR / "head.json"
_GENESIS = "0" * 64


def _canonical(entry: dict) -> str:
    # deterministic serialization so the hash is reproducible
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def _hash(prev_hash: str, entry: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(entry)).encode()).hexdigest()


def _last_hash() -> str:
    return _tail()[1]


def _tail() -> tuple[int, str]:
    """(number of entries, hash of the newest one) of the local file."""
    if not _AUDIT_FILE.exists():
        return 0, _GENESIS
    last, n = _GENESIS, 0
    with _AUDIT_FILE.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    last = json.loads(line)["curr_hash"]
                    n += 1
                except (json.JSONDecodeError, KeyError):
                    continue
    return n, last


def _read_head() -> dict | None:
    try:
        return json.loads(_HEAD_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_head(count: int, curr: str) -> None:
    tmp = _HEAD_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"count": count, "curr_hash": curr}), encoding="utf-8")
    os.replace(tmp, _HEAD_FILE)


def log_event(actor: str, action: str, target: str = "",
              detail: dict | None = None, mirror_cloud: bool = True) -> dict:
    """Append one tamper-evident entry and return it."""
    _AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    body = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "actor": actor,
        "action": action,
        "target": target,
        "detail": json.loads(json.dumps(detail or {}, default=str)),
    }
    # scanner, worker and API run in separate processes/containers but share
    # this file: hold an exclusive lock while reading the last hash and
    # appending, so two writers can never fork the chain
    with file_lock(_AUDIT_DIR / ".lock"):
        count, prev = _tail()
        curr = _hash(prev, body)
        row = {**body, "prev_hash": prev, "curr_hash": curr}
        with _AUDIT_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        _write_head(count + 1, curr)

    if mirror_cloud:
        try:
            from .db import get_service_client
            client = get_service_client()
            if client:
                client.table("audit_log").insert({
                    "actor": actor, "action": action, "target": target,
                    "detail": body["detail"], "prev_hash": prev,
                    "curr_hash": curr,
                }).execute()
        except Exception:
            pass  # cloud mirror is best-effort; local chain is source of truth
    return row


def verify_chain() -> tuple[bool, int, str]:
    """
    Recompute the whole chain. Returns (ok, entries_checked, message).
    ok=False means a row was altered/removed after it was written.
    """
    if not _AUDIT_FILE.exists():
        head = _read_head()
        if head and head.get("count"):
            return False, 0, (f"Audit log file is missing but the head anchor records "
                              f"{head['count']} entries.")
        return True, 0, "No audit log yet."
    prev = _GENESIS
    n = 0
    with _AUDIT_FILE.open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            n += 1
            row = json.loads(line)
            body = {k: row[k] for k in ("ts", "actor", "action", "target", "detail")}
            if row.get("prev_hash") != prev:
                return False, n, f"Broken link at entry {i}: prev_hash mismatch."
            if _hash(prev, body) != row.get("curr_hash"):
                return False, n, f"Tampered content at entry {i}: hash mismatch."
            prev = row["curr_hash"]
    head = _read_head()
    if head is not None and (head.get("count") != n or head.get("curr_hash") != prev):
        if isinstance(head.get("count"), int) and head["count"] > n:
            return False, n, (f"Entries missing at the end: the head anchor records "
                              f"{head['count']} entries, the file has {n}.")
        return False, n, "Head anchor does not match the newest entry (audit/head.json)."
    note = "" if head is not None else " (no head anchor yet: written from the next entry on)"
    return True, n, f"Chain intact: {n} entries verified.{note}"


def local_hashes() -> set[str]:
    out: set[str] = set()
    if _AUDIT_FILE.exists():
        with _AUDIT_FILE.open("r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.add(json.loads(line)["curr_hash"])
                except (ValueError, KeyError):
                    continue
    return out


def verify_against_cloud(client, recent: int = 50) -> dict:
    """
    The newest entries mirrored to Supabase must still be in the local chain.
    If they are not, local entries were removed (or another engine writes to
    the same Supabase project). The cloud copy is best-effort, so local entries
    missing in the cloud are fine.
    """
    if not client:
        return {"checked": 0, "missing_locally": 0, "ok": True, "note": "cloud not configured"}
    try:
        rows = (client.table("audit_log").select("curr_hash,action,ts")
                .order("id", desc=True).limit(recent).execute().data or [])
    except Exception as e:
        return {"checked": 0, "missing_locally": 0, "ok": True, "note": f"cloud not readable: {e}"[:120]}
    have = local_hashes()
    missing = [r for r in rows if r.get("curr_hash") not in have]
    return {"checked": len(rows), "missing_locally": len(missing), "ok": not missing,
            "first_missing": (missing[0].get("action") if missing else None)}
