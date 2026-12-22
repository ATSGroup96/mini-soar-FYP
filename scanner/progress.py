"""
Live progress of a scan, for the dashboard (GET /scan/status -> "progress").

The engine reports each of the 7 steps of a scan, the tool in use and what it
has found so far. The state is kept in memory (a scan started from the
dashboard runs in the API process) and written to data/.scan_progress.json
(a scan started from the command line runs in another process).

Reporting progress must never break a scan: every function here swallows its
own errors.

  start(scope)                 a new scan begins
  step(key, tool)              one of STEPS begins (again for every machine)
  machine(ip, index, total)    which machine is being scanned
  scan_row(scan_id)            the scan's row in the database (for the dashboard)
  event(text, level)           one line for "Found so far"
  totals(**counts)             open ports / findings / used in attacks so far
  finish(state, error)         "done" or "failed"
  current()                    the latest progress, or None
"""
from __future__ import annotations

import copy
import json
import os
import threading
import time
import uuid
from pathlib import Path

# the 7 steps of a scan, in order: (key, name shown on the dashboard)
STEPS = [
    ("discover", "Find machines"),
    ("ports", "Scan ports"),
    ("match", "Match and score"),
    ("logins", "Try default logins"),
    ("settings", "Check settings"),
    ("sharing", "Check file sharing"),
    ("save", "Save results"),
]
_NAMES = dict(STEPS)
_NUMBER = {key: i + 1 for i, (key, _) in enumerate(STEPS)}

LEVELS = ("info", "low", "medium", "high", "critical")
MAX_EVENTS = 40
PATH = Path("./data/.scan_progress.json")

_lock = threading.Lock()
_state: dict | None = None          # the scan of THIS process (None: none yet)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def level_for_risk(risk: float | None) -> str:
    """Risk 0-100 -> the colour level of a "Found so far" line."""
    r = float(risk or 0)
    if r >= 80:
        return "critical"
    if r >= 60:
        return "high"
    if r >= 40:
        return "medium"
    if r > 0:
        return "low"
    return "info"


def _save() -> None:
    """Write the state to the file (caller holds the lock). Best effort."""
    if _state is None:
        return
    try:
        PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = PATH.with_name(f"{PATH.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(_state), encoding="utf-8")
        for _ in range(3):              # Windows: the reader may hold the file a moment
            try:
                os.replace(tmp, PATH)
                return
            except PermissionError:
                time.sleep(0.05)
        tmp.unlink(missing_ok=True)
    except Exception:
        pass


def _change(fn) -> None:
    """Apply fn(state) under the lock, count the change, save. Never raises."""
    try:
        with _lock:
            if _state is None:
                return
            fn(_state)
            _state["seq"] += 1
            _state["updated_at"] = _now()
            _save()
    except Exception:
        pass


def start(scope: str) -> None:
    global _state
    try:
        with _lock:
            _state = {
                "run": uuid.uuid4().hex, "seq": 0, "state": "running",
                "scope": scope, "started_at": _now(), "updated_at": _now(),
                "finished_at": None, "error": None,
                "step": 0, "step_key": None, "step_name": None, "step_started_at": None,
                "step_count": len(STEPS),
                "steps": [{"key": k, "name": n} for k, n in STEPS],
                "scan_id": None,
                "tool": "", "machine": None, "machine_index": 0, "machine_count": 0,
                "totals": {"machines": 0, "open_ports": 0, "findings": 0, "kev": 0},
                "events": [],
            }
            _save()
    except Exception:
        pass


def step(key: str, tool: str = "") -> None:
    if key not in _NUMBER:
        return

    def fn(s):
        s.update(step=_NUMBER[key], step_key=key, step_name=_NAMES[key],
                 step_started_at=_now(), tool=tool)
    _change(fn)


def tool(text: str) -> None:
    """The tool changes inside a step (e.g. TLS check, then Nuclei)."""
    _change(lambda s: s.update(tool=text))


def scan_row(scan_id: str | None) -> None:
    """The id of this scan's row in the scans table (once live results opened it)."""
    if scan_id:
        _change(lambda s: s.update(scan_id=scan_id))


def machine(ip: str, index: int, total: int) -> None:
    _change(lambda s: s.update(machine=ip, machine_index=index, machine_count=total))


def event(text: str, level: str = "info") -> None:
    lvl = level if level in LEVELS else "info"

    def fn(s):
        s["events"].append({"at": _now(), "step": s.get("step_key"), "text": str(text)[:300],
                            "level": lvl})
        del s["events"][:-MAX_EVENTS]
    _change(fn)


def totals(**counts: int) -> None:
    def fn(s):
        for k, v in counts.items():
            if k in s["totals"]:
                s["totals"][k] = int(v or 0)
    _change(fn)


def finish(state: str = "done", error: str | None = None) -> None:
    def fn(s):
        s.update(state=state if state in ("done", "failed") else "done",
                 finished_at=_now(), error=(str(error)[:300] if error else None), tool="")
    _change(fn)


def _read_file() -> dict | None:
    try:
        data = json.loads(PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "run" in data else None
    except Exception:
        return None


def current() -> dict | None:
    """The latest progress: this process's scan, or the file (a CLI scan),
    whichever is newer."""
    with _lock:
        mine = copy.deepcopy(_state)
    disk = _read_file()
    if mine is None:
        return disk
    if disk is None:
        return mine
    if disk["run"] == mine["run"]:
        return mine if mine["seq"] >= disk.get("seq", 0) else disk
    # another process started a scan after ours
    return disk if (disk.get("started_at") or "") > (mine.get("started_at") or "") else mine


def reset_for_tests() -> None:
    global _state
    with _lock:
        _state = None
