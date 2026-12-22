"""
One place that raises a dashboard notification.

A notification (an "alert" on the dashboard's Alerts page) is a row in
public.notifications. The dashboard shows it live through Supabase Realtime.

Best-effort on purpose: a notification problem never breaks a scan.
"""
from __future__ import annotations

LEVELS = ("info", "low", "medium", "high", "critical")


def notify(client, level: str, title: str, body: str = "", link: str = "/dashboard") -> dict:
    """Insert the notification. Returns {"stored": bool}."""
    out = {"stored": False}
    if client is None:
        return out
    if level not in LEVELS:
        level = "info"
    try:
        client.table("notifications").insert(
            {"level": level, "title": title, "body": body, "link": link}).execute()
        out["stored"] = True
    except Exception:
        pass
    return out
