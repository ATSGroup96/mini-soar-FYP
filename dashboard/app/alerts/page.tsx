"use client";
// Alerts: what changed on the network since the scan before (saved by the
// scanner in the notifications table), newest first, with mark as read.
import { useState } from "react";
import Link from "next/link";
import { Socket } from "@/components/PortPanel";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { fmtDate, LEVEL_COLOR } from "@/lib/risk";

type Alert = { id: string; level: string; title: string; body: string | null; link: string | null; read: boolean; created_at: string };

// the scanner's titles, in the words of this dashboard
const TITLE: Record<string, string> = {
  "Rogue / unknown device": "Unknown device on the network",
  "Device hardware changed": "A different device uses a known address",
  "Watchlisted CVE found": "A CVE from your watchlist was found",
  "New open port": "New open port",
  "Software version changed": "Software version changed",
  "Scan of a host did not finish": "Scan of a machine did not finish",
};
const GO: Record<string, string> = { "/assets": "See the device", "/vulnerabilities": "See the finding" };

const KINDS: [string, string][] = [
  ["Unknown device", "A device appears that nobody has approved."],
  ["A different device uses a known address", "The hardware address (MAC) of a known machine changed."],
  ["Watchlist match", "A scan finds a CVE from your watchlist."],
  ["New open port", "A port is open that was closed before."],
  ["Software version changed", "A service has a different version than before."],
  ["Scan of a machine did not finish", "A machine stopped answering during the scan."],
];

export default function AlertsPage() {
  const alerts = useTable<Alert>("notifications", { orderBy: "created_at", limit: 500 });
  const [msg, setMsg] = useState("");
  const unread = alerts.rows.filter((a) => !a.read).length;

  async function mark(body: { ids?: string[]; all?: boolean; read?: boolean }) {
    setMsg("");
    try { await api.alertsRead(body); alerts.reload(); }
    catch (e: any) { setMsg(`It did not work: ${e.message}`); }
  }

  const linkFor = (a: Alert) => {
    if (a.link === "/vulnerabilities") {
      const cve = (a.body || "").match(/CVE-\d{4}-\d{4,}/i)?.[0];
      return cve ? `/vulnerabilities?q=${cve}` : "/vulnerabilities";
    }
    return a.link || "/dashboard";
  };

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "10px 24px", alignItems: "end", justifyContent: "space-between", marginBottom: 16 }}>
        <div>
          <h1 className="h1">{unread ? `${unread} new alert${unread === 1 ? "" : "s"}` : "No new alerts"}</h1>
          <p style={{ margin: "6px 0 0", fontSize: 17 }}>Things that changed on the network, newest first.</p>
        </div>
        <button type="button" className="btn2" disabled={!unread} onClick={() => mark({ all: true })}>Mark all as read</button>
      </div>
      {msg && <p role="status" className="bad"><b>{msg}</b></p>}
      <div style={{ display: "flex", flexWrap: "wrap", gap: "28px 56px", alignItems: "flex-start" }}>
        <ul style={{ flex: "1.9 1 620px", minWidth: 0, margin: 0, padding: 0, listStyle: "none", borderTop: "2px solid var(--st)" }}>
          {alerts.rows.map((a) => (
            <li key={a.id} style={{ display: "flex", flexWrap: "wrap", gap: "8px 20px", alignItems: "flex-start", padding: "16px 8px",
              borderBottom: "1px solid var(--ln)", background: a.read ? "transparent" : "var(--sel)" }}>
              <span style={{ marginTop: 3 }}>
                <Socket fill={a.read ? "none" : LEVEL_COLOR[a.level] || LEVEL_COLOR.info} line={a.read ? "var(--mut)" : "#17252B"}
                  pin={a.read ? "var(--mut)" : "#17252B"} />
              </span>
              <div style={{ flex: "1 1 340px", minWidth: 0 }}>
                <div style={{ fontSize: 18, fontWeight: 600 }}>{TITLE[a.title] || a.title}{a.read ? "" : " (new)"}</div>
                <div>{a.body}</div>
                <div className="mut">{fmtDate(a.created_at)}</div>
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "4px 10px" }}>
                <Link href={linkFor(a)} style={{ padding: "11px 8px", fontWeight: 600 }}>{GO[a.link || ""] || "Open"}</Link>
                <button type="button" className="lbtn" onClick={() => mark({ ids: [a.id], read: !a.read })}>
                  {a.read ? "Mark as new" : "Mark as read"}
                </button>
              </div>
            </li>
          ))}
          {!alerts.loading && !alerts.rows.length && <li style={{ padding: "16px 8px" }}>No alerts yet. They appear after a scan finds a change.</li>}
        </ul>
        <section aria-label="What creates an alert" style={{ flex: "1 1 340px", minWidth: 0 }}>
          <h2 className="h2">What creates an alert</h2>
          <dl style={{ margin: "8px 0 0" }}>
            {KINDS.map(([a, b]) => (
              <div key={a} style={{ padding: "9px 0", borderBottom: "1px solid var(--ln)" }}>
                <dt style={{ fontWeight: 600 }}>{a}</dt><dd style={{ margin: 0 }}>{b}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
    </>
  );
}
