"use client";
// Assets: a map of every allowed address (which answered, which are never
// scanned) and the devices found, with "Scan this device" for an analyst or an
// admin and "Mark as known" for an admin.
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { useRole } from "@/lib/me";
import { useScan } from "@/lib/scan";
import { type Asset, type Service, type Vuln, badgeColor, fmtDate, gradeOf, ipOnly, isOpen, num, rayColor } from "@/lib/risk";

const MAX_CELLS = 1024;

/** every host address of the IPv4 ranges ("192.168.56.0/24" -> .1 to .254), at most MAX_CELLS */
function addresses(ranges: string[]): string[] {
  const out: string[] = [];
  for (const r of ranges) {
    const m = r.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/);
    if (!m) continue;
    const bits = Number(m[5]);
    if (bits < 16 || bits > 32) continue;
    const base = ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4];
    const size = 2 ** (32 - bits);
    const start = base - (base % size);
    const first = size > 2 ? 1 : 0;
    const last = size > 2 ? size - 2 : size - 1;
    for (let i = first; i <= last && out.length < MAX_CELLS; i++) {
      const n = start + i;
      out.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."));
    }
  }
  return out;
}

export default function AssetsPage() {
  const assets = useTable<Asset>("assets", { orderBy: "risk_score" });
  const services = useTable<Service>("services", { limit: 20000 });
  const vulns = useTable<Vuln>("vulnerabilities", { limit: 50000 });
  const role = useRole();
  const { status, running, start } = useScan();
  const canScan = role === "analyst" || role === "admin";
  const [scope, setScope] = useState<{ allowed: string[]; deny: string[] } | null>(null);
  const [over, setOver] = useState<string | null>(null);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState("");

  useEffect(() => {
    api.getScope().then((s: any) => setScope({ allowed: s.allowed_ranges || [], deny: s.deny_hosts || [] }))
      .catch(() => setScope({ allowed: [], deny: [] }));
  }, []);

  const byIp = useMemo(() => Object.fromEntries(assets.rows.map((a) => [ipOnly(a.ip), a])), [assets.rows]);
  const cells = useMemo(() => addresses(scope?.allowed || []), [scope]);
  const deny = new Set((scope?.deny || []).map(ipOnly));
  const openPorts = (a: Asset) => services.rows.filter((s) => s.asset_id === a.id && (s.state || "open") === "open").length;
  const findings = (a: Asset) => vulns.rows.filter((v) => v.asset_id === a.id && isOpen(v)).length;
  const scanningNow = (a: Asset) => running && status?.progress?.state === "running"
    && (status.progress.machine === ipOnly(a.ip) || status.progress.scope === ipOnly(a.ip));
  const n = assets.rows.length;
  const last = assets.rows.map((a) => a.last_seen || "").sort().pop();
  const tip = over ? (byIp[over] ? `${over}: answered, ${openPorts(byIp[over])} open ports`
    : deny.has(over) ? `${over}: never scanned, it is on the blocked list` : `${over}: no answer`) : "Point at a box to see its address.";

  async function flip(a: Asset) {
    setBusy(a.id); setMsg("");
    try {
      await api.authorizeAsset(ipOnly(a.ip), !a.is_authorized, "set on the Assets page");
      setMsg(a.is_authorized ? `${ipOnly(a.ip)} is an unknown device again.`
        : `${ipOnly(a.ip)} is now a known device. From the next scan its findings no longer get the 6 points for an unknown device.`);
      assets.reload();
    } catch (e: any) {
      setMsg(String(e.message).startsWith("403") ? "Only an admin can approve devices." : `It did not work: ${e.message}`);
    }
    setBusy("");
  }

  return (
    <>
      <h1 className="h1">{n} device{n === 1 ? "" : "s"} found on the lab network</h1>
      <p className="lede">
        {cells.length ? `The scanner asks ${cells.length - [...deny].filter((d) => cells.includes(d)).length} addresses. ` : ""}
        {last ? `Last seen: ${fmtDate(last)}.` : "Press Run scan to look for devices."}
      </p>

      {cells.length > 0 && (
        <section aria-label="Address map" className="panel" style={{ padding: "22px 26px 20px" }}>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "6px 24px", alignItems: "baseline", justifyContent: "space-between", marginBottom: 14 }}>
            <h2 className="h2">{cells.length > 1 ? `${cells[0]} to ${cells[cells.length - 1]}` : cells[0]}</h2>
            <span className="pm" role="status">{tip}</span>
          </div>
          <div role="img" aria-label={`Map of ${cells.length} addresses. ${n} answered.`}
            style={{ display: "grid", gridTemplateColumns: `repeat(auto-fill, minmax(${cells.length > 300 ? 18 : 32}px, 1fr))`, gap: 4 }}>
            {cells.map((ip) => {
              const a = byIp[ip];
              const tail = ip.split(".")[3];
              return (
                <div key={ip} onMouseEnter={() => setOver(ip)} title={ip}
                  style={{ height: cells.length > 300 ? 18 : 28, borderRadius: 3, textAlign: "center", color: "#17252B",
                    font: `600 ${cells.length > 300 ? 11 : 14}px/${cells.length > 300 ? 18 : 28}px var(--cond)`,
                    background: a ? rayColor(num(a.risk_score) || 1) : deny.has(ip) ? "#8FA8B2" : "#2C4754" }}>
                  {a || deny.has(ip) ? tail : ""}
                </div>
              );
            })}
          </div>
          <div className="legend pm" style={{ marginTop: 14 }}>
            <span><i className="sw" style={{ background: "var(--r4)" }} />answered (colour = its risk)</span>
            <span><i className="sw" style={{ background: "#2C4754" }} />no answer</span>
            <span><i className="sw" style={{ background: "#8FA8B2" }} />never scanned, because it is on the blocked list</span>
          </div>
        </section>
      )}

      {msg && <p role="status" className="msg" style={{ marginTop: 18 }}>{msg}</p>}
      <section aria-label="Devices" style={{ marginTop: 26 }}>
        <div className="scroll">
          <table className="tbl" style={{ minWidth: 980 }}>
            <thead><tr>
              <th scope="col" style={{ width: "21%" }}>Device</th><th scope="col" style={{ width: "16%" }}>Operating system</th>
              <th scope="col" className="r" style={{ width: "9%" }}>Open ports</th><th scope="col" className="r" style={{ width: "9%" }}>Findings</th>
              <th scope="col" style={{ width: "11%" }}>Risk</th><th scope="col" style={{ width: "14%" }}>Last seen</th>
              <th scope="col" style={{ width: "20%" }}>Known to us?</th>
            </tr></thead>
            <tbody>
              {assets.rows.map((a) => (
                <tr key={a.id}>
                  <th scope="row">
                    <b style={{ fontWeight: 600, fontSize: 18 }}>{ipOnly(a.ip)}</b><br />
                    {a.hostname || "no name"}<br />
                    {a.mac ? `MAC ${a.mac}` : "MAC not known"}<br />
                    <Link href={`/dashboard?ip=${encodeURIComponent(ipOnly(a.ip))}`} style={{ display: "inline-block", padding: "8px 0", fontWeight: 600 }}>Show its ports</Link>
                    {canScan && !deny.has(ipOnly(a.ip)) && (
                      <><br />
                        <button type="button" className="btn2" disabled={running} onClick={() => start([ipOnly(a.ip)])}
                          aria-label={`Scan only ${ipOnly(a.ip)}`}>
                          {scanningNow(a) ? "Scanning" : "Scan this device"}
                        </button>
                      </>
                    )}
                  </th>
                  <td>{!services.loading && openPorts(a) === 0
                    ? "unknown, no open port to identify it" : a.os_guess || "unknown"}</td>
                  <td className="r num">{services.loading ? "Loading" : openPorts(a)}</td>
                  <td className="r num">{vulns.loading ? "Loading" : vulns.error ? "not loaded" : findings(a)}</td>
                  <td>{a.risk_score != null
                    ? <span className="risk num" style={{ background: badgeColor(a.risk_score) }}>{a.risk_grade || gradeOf(num(a.risk_score))}, {num(a.risk_score).toFixed(1)}</span>
                    : "not scored"}</td>
                  <td>{fmtDate(a.last_seen)}</td>
                  <td>
                    <b style={{ fontWeight: 600 }}>{a.is_authorized ? "Known device" : "Unknown device"}</b><br />
                    {a.is_authorized ? "Approved by an admin." : "Nobody has approved it yet."}<br />
                    {role === "admin" ? (
                      <button type="button" className="btn2" style={{ marginTop: 10 }} disabled={busy === a.id} onClick={() => flip(a)}>
                        {a.is_authorized ? "Mark as unknown" : "Mark as known"}
                      </button>
                    ) : <span className="mut">Only an admin can approve devices.</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!assets.loading && n === 0 && <p>No device found yet. Press Run scan to look for devices on the lab network.</p>}
      </section>
    </>
  );
}
