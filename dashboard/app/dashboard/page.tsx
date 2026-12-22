"use client";
// Overview: the scan route, the port circle and patch panel of one machine, and
// below it either the live scan (7 steps, tool in use, found so far) or the
// result (severity, the chosen port's score, what to fix first).
import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import PortPanel, { type PortInfo } from "@/components/PortPanel";
import Breakdown from "@/components/Breakdown";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { useScan, percentDone, STEP_INFO, type Progress } from "@/lib/scan";
import {
  type Asset, type Service, type Vuln, type Scan, SEVERITIES, GRADE_HEADLINE, LEVEL_COLOR,
  findingName, fmtDate, fmtDuration, gradeOf, ipOnly, isOpen, num,
} from "@/lib/risk";

function software(s: Service) {
  return [s.product, s.version].filter(Boolean).join(" ") || s.service_name || "unknown software";
}

// ---- the route: This PC -> lab network -> machine --------------------------------
function Route({ scope, name, ip, live, found }: { scope: string; name: string; ip: string; live: boolean; found: boolean }) {
  const cable = (on: boolean, seen: boolean) => (
    <svg height="14" viewBox="0 0 200 14" preserveAspectRatio="none" aria-hidden="true" style={{ flex: "1 1 60px", minWidth: 40 }}>
      <path className={on ? "live" : ""} d="M0 7H200" stroke={on ? "#0B8FB8" : seen ? "var(--st)" : "#8FA3AC"}
        strokeWidth="4" strokeDasharray={on || !seen ? "12 8" : "none"} />
    </svg>
  );
  const ink = found ? "var(--st)" : "var(--mut)";
  return (
    <section aria-label="Scan route" style={{ display: "flex", alignItems: "center", gap: 14, padding: "4px 2px 16px", flexWrap: "wrap" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <svg width="38" height="34" viewBox="0 0 38 34" fill="none" stroke="var(--st)" strokeWidth="2.4" aria-hidden="true"><path d="M3 3h32v21H3zM19 24v7M11 31h16" /></svg>
        <div style={{ lineHeight: 1.25 }}><b style={{ fontWeight: 600 }}>This PC</b><br />runs the scanner</div>
      </div>
      {cable(live, true)}
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <svg width="46" height="26" viewBox="0 0 46 26" fill="none" stroke="var(--st)" strokeWidth="2.4" aria-hidden="true"><path d="M2 5h42v16H2zM8 11v5M14 11v5M20 11v5M26 11v5M34 13h5" /></svg>
        <div style={{ lineHeight: 1.25 }}><b style={{ fontWeight: 600 }}>Lab network</b><br />{scope || "allowed network"}</div>
      </div>
      {cable(live && found, found)}
      <div style={{ display: "flex", alignItems: "center", gap: 10, color: ink }}>
        <svg width="30" height="36" viewBox="0 0 30 36" fill="none" stroke={ink} strokeWidth="2.4" aria-hidden="true"><path d="M3 2h24v32H3zM8 9h14M8 15h14M15 27h.1" /></svg>
        <div style={{ lineHeight: 1.25 }}><b style={{ fontWeight: 600 }}>{found ? name : "No machine yet"}</b><br />
          {found ? ip : live ? "waiting for an answer" : "run a scan to look"}</div>
      </div>
    </section>
  );
}

function Figures({ ports, findings, kev, wait = "" }: { ports: number; findings: number; kev: number; wait?: string }) {
  const big = { font: "600 32px/1.1 var(--cond)", color: "#FFFFFF" } as const;
  return (
    <div className="pm num" style={{ display: "flex", flexWrap: "wrap", gap: "6px 34px", fontSize: 16 }}>
      {wait ? <div>{wait}</div> : <>
      <div><span style={big}>{ports}</span> open port{ports === 1 ? "" : "s"}</div>
      <div><span style={big}>{findings}</span> finding{findings === 1 ? "" : "s"}</div>
      <div><span style={big}>{kev}</span> used in real attacks</div>
      </>}
    </div>
  );
}

// ---- the live scan -------------------------------------------------------------------
function LiveScan({ p }: { p: Progress }) {
  const step = Math.max(1, p.step || 1);
  const info = STEP_INFO[step - 1];
  const events = [...(p.events || [])].reverse().slice(0, 6);
  return (
    <div style={{ marginTop: 24 }}>
      <ol aria-label="Scan steps" className="rail">
        {STEP_INFO.map((s, i) => {
          const cls = i + 1 < step ? "done" : i + 1 === step ? "now" : "";
          return <li key={s.key} className={cls}>{s.name}<small>{i + 1 < step ? "done" : s.time}</small></li>;
        })}
      </ol>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "24px 48px", marginTop: 24 }}>
        <section style={{ flex: "1 1 380px", minWidth: 0 }}>
          <h2 className="h2">Step {step} of 7: {info.name}</h2>
          {p.machine_count > 1 && <p className="mut" style={{ margin: "4px 0 0" }}>Machine {p.machine_index} of {p.machine_count}: {p.machine}</p>}
          <p style={{ margin: "8px 0 14px", fontSize: 18, maxWidth: "48ch" }}>{info.why}</p>
          <div className="mut">Tool in use</div>
          <code className="code" style={{ marginTop: 4 }}>{p.tool || "starting"}</code>
        </section>
        <section style={{ flex: "1.3 1 460px", minWidth: 0 }} aria-live="polite">
          <h2 className="h2" style={{ marginBottom: 6 }}>Found so far</h2>
          <ul className="found" style={{ minHeight: 190 }}>
            {events.map((e, i) => (
              <li key={`${e.at}-${i}`}>
                <i className="sw" style={{ width: 11, height: 11, background: LEVEL_COLOR[e.level] || LEVEL_COLOR.info, border: "1px solid #17252B" }} />
                <span>{e.text}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}

// ---- the page --------------------------------------------------------------------------
export default function Overview() {
  const assets = useTable<Asset>("assets", { orderBy: "risk_score" });
  const services = useTable<Service>("services", { limit: 20000 });
  const vulns = useTable<Vuln>("vulnerabilities", { orderBy: "ml_risk_score", limit: 50000 });
  const scans = useTable<Scan>("scans", { orderBy: "started_at", limit: 20 });
  const { status, running, now } = useScan();
  const progress = status?.progress || null;
  const [scope, setScope] = useState("");
  const [chosenIp, setChosenIp] = useState<string | null>(null);
  const [sel, setSel] = useState<number | null>(null);
  const [hov, setHov] = useState(-1);

  // a scan just ended: read everything again (the scans table sends no live updates)
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) {
      scans.reload(); assets.reload(); services.reload(); vulns.reload();
    }
    wasRunning.current = running;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  useEffect(() => {
    api.getScope().then((s: any) => setScope((s.allowed_ranges || []).join(", "))).catch(() => {});
    const ip = new URLSearchParams(window.location.search).get("ip");
    if (ip) setChosenIp(ip);
  }, []);

  // the machine on screen: the one being scanned, the one chosen, or the riskiest
  const scanningIp = running && progress?.machine ? progress.machine : null;
  const asset = useMemo(() => {
    const want = scanningIp || chosenIp;
    return assets.rows.find((a) => ipOnly(a.ip) === want) || (scanningIp ? undefined : assets.rows[0]);
  }, [assets.rows, scanningIp, chosenIp]);

  const ports: PortInfo[] = useMemo(() => {
    if (!asset) return [];
    let svc = services.rows.filter((s) => s.asset_id === asset.id && (s.state || "open") === "open");
    // during a scan: only the ports this scan has already confirmed
    if (running) svc = progress?.scan_id ? svc.filter((s) => s.scan_id === progress.scan_id) : [];
    const stats: Record<string, { count: number; risk: number; kev: number }> = {};
    for (const v of vulns.rows) {
      if (v.asset_id !== asset.id || !isOpen(v) || !v.service_id) continue;
      const s = (stats[v.service_id] ||= { count: 0, risk: 0, kev: 0 });
      s.count += 1;
      s.risk = Math.max(s.risk, num(v.ml_risk_score));
      if (v.in_kev) s.kev += 1;
    }
    return svc.sort((a, b) => a.port - b.port).map((s) => ({
      port: s.port, name: s.service_name || "unknown", software: software(s),
      count: stats[s.id]?.count || 0, risk: stats[s.id]?.risk || 0, kev: stats[s.id]?.kev || 0, scored: true,
    }));
  }, [asset, services.rows, vulns.rows, running, progress?.scan_id]);

  const mine = useMemo(() => (asset ? vulns.rows.filter((v) => v.asset_id === asset.id && isOpen(v)) : []),
    [asset, vulns.rows]);
  const riskiest = ports.reduce((best, p, i) => (p.risk > (ports[best]?.risk ?? -1) ? i : best), 0);
  const chosen = sel != null && sel < ports.length ? sel : riskiest;
  const active = hov >= 0 ? hov : chosen;
  const port = ports[chosen];
  const portSvc = asset && port ? services.rows.find((s) => s.asset_id === asset.id && s.port === port.port) : undefined;
  const top = portSvc ? mine.filter((v) => v.service_id === portSvc.id).sort((a, b) => num(b.ml_risk_score) - num(a.ml_risk_score))[0] : undefined;

  const lastDone = scans.rows.find((s) => s.status === "completed");
  const lastRow = scans.rows[0];
  const failed = !running && (progress ? progress.state === "failed" : lastRow?.status === "failed");
  const failReason = progress?.error || lastRow?.summary?.error || "unknown reason";
  const loading = assets.loading || services.loading || vulns.loading;
  const empty = !running && !loading && assets.rows.length === 0;
  // until every table is read, a count of 0 would be wrong: show a text instead
  const wait = running ? "" : loading ? "Loading the ports and findings"
    : services.error || vulns.error ? "The ports and findings could not be loaded. Reload the page." : "";
  const pct = percentDone(progress, now);
  const machineFound = running ? Boolean(progress?.machine) : Boolean(asset);
  const ip = running ? progress?.machine || "" : ipOnly(asset?.ip);
  const name = asset?.hostname ? asset.hostname : "Machine";
  const grade = asset?.risk_grade || gradeOf(num(asset?.risk_score));
  const kev = mine.filter((v) => v.in_kev).length;
  const fixFirst = useMemo(() => {
    const seen = new Set<string>();
    return [...mine].sort((a, b) => num(b.ml_risk_score) - num(a.ml_risk_score))
      .filter((v) => (seen.has(findingName(v)) ? false : (seen.add(findingName(v)), true))).slice(0, 4);
  }, [mine]);
  const portOf = (v: Vuln) => services.rows.find((s) => s.id === v.service_id)?.port;

  let headline: string, sub: string;
  if (running) {
    headline = machineFound ? `Scanning ${ip}` : "Looking for machines";
    sub = `${pct}% done. ` + (progress?.step_key === "settings" ? "This is the longest step, about 10 minutes." : "Results appear here as they are found.");
  } else if (empty) {
    headline = "No scan has been run yet";
    sub = "Press Run scan. Each socket will show one open port of the machine we find.";
  } else if (asset) {
    const noPorts = !wait && ports.length === 0;
    headline = noPorts ? "No open ports on this machine"
      : asset.risk_score == null ? "This machine is not scored" : `This machine is ${GRADE_HEADLINE[grade] || "scored"}`;
    const worst = ports[riskiest];
    // the newest scan may have covered another machine only: then show when this one was last seen
    const inLastScan = Boolean(lastDone?.started_at && asset.last_seen
      && Date.parse(asset.last_seen) >= Date.parse(lastDone.started_at));
    sub = (noPorts
      ? `${ipOnly(asset.ip)} answered the scanner, but none of the ports we check is open. So there is nothing to score. `
      : `${ipOnly(asset.ip)}${asset.os_guess ? ` runs ${asset.os_guess}` : ""}. `) +
      (!wait && worst && worst.risk ? `The ${worst.name} service on port ${worst.port} is the biggest risk. Choose any port to see why. ` : "") +
      (!inLastScan ? `Last seen: ${fmtDate(asset.last_seen)}.` : lastDone ? `Last scan: ${fmtDate(lastDone.finished_at)}${lastDone.summary?.duration_sec ? `, took ${fmtDuration(lastDone.summary.duration_sec)}` : ""}.` : "");
  } else {
    headline = "Loading the results";
    sub = "";
  }

  return (
    <>
      {failed && (
        <section role="alert" className="bad">
          <b>The last scan did not finish.</b> Reason: {failReason}<br />
          Check that Mini-SOAR, the lab machine and the internet connection are working, then press Run scan again.
          {assets.rows.length > 0 && " The results below are from the last finished scan."}
        </section>
      )}
      <Route scope={progress?.scope && running ? progress.scope : scope} name={name} ip={ip} live={running} found={machineFound} />

      {!running && assets.rows.length > 1 && (
        <div role="group" aria-label="Machines" style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center", marginBottom: 14 }}>
          <span style={{ fontWeight: 600, marginRight: 6 }}>Machines:</span>
          {assets.rows.map((a) => (
            <button key={a.id} type="button" className="btn2" aria-pressed={a.id === asset?.id}
              onClick={() => { setChosenIp(ipOnly(a.ip)); setSel(null); }}>
              {ipOnly(a.ip)}, {a.risk_score == null ? "not scored" : `grade ${a.risk_grade || gradeOf(num(a.risk_score))}`}
            </button>
          ))}
        </div>
      )}

      <PortPanel ports={wait ? [] : ports} active={empty || wait ? -1 : active} onPick={(i) => setSel(i)} onHover={setHov}
        core={running ? `${pct}%` : empty || !asset || asset.risk_score == null ? "" : grade}
        coreNote={running ? "done" : empty || !asset ? "no data" : asset.risk_score == null ? "not scored" : `${Math.round(num(asset.risk_score))} of 100`}
        coreHot={!running && !empty && Boolean(asset) && num(asset?.risk_score) >= 80} sweeping={running}>
        <div>
          <h1 className="h1">{headline}</h1>
          {sub && <p className="pm" style={{ margin: "6px 0 0", fontSize: 17, maxWidth: "62ch" }}>{sub}</p>}
        </div>
        <Figures ports={running ? progress?.totals.open_ports || 0 : ports.length}
          findings={running ? progress?.totals.findings || 0 : mine.length}
          kev={running ? progress?.totals.kev || 0 : kev} wait={empty ? "" : wait} />
      </PortPanel>

      {running && progress && <LiveScan p={progress} />}

      {empty && (
        <section style={{ marginTop: 26, maxWidth: "66ch" }}>
          <h2 className="h2">What will happen when you run a scan</h2>
          <ol style={{ margin: "10px 0 0", paddingLeft: 22, fontSize: 17, listStyle: "decimal" }}>
            <li style={{ padding: "3px 0" }}>The scanner looks for machines on the lab network and reads their open ports.</li>
            <li style={{ padding: "3px 0" }}>It matches the software it finds with known weaknesses and scores each one.</li>
            <li style={{ padding: "3px 0" }}>Sockets light up here within a minute. The deeper checks take about 12 minutes.</li>
          </ol>
        </section>
      )}

      {!running && asset && !wait && (
        <>
          <section aria-label="Findings by severity" style={{ display: "flex", flexWrap: "wrap", gap: "14px 40px", alignItems: "center", marginTop: 24 }}>
            <div style={{ flex: "1 1 640px", minWidth: 0 }}>
              <h2 className="h2">How severe the {mine.length} findings are</h2>
              <div aria-hidden="true" style={{ display: "flex", gap: 2, height: 26, margin: "10px 0 8px" }}>
                {SEVERITIES.map((s) => {
                  const n = mine.filter((v) => (v.severity || "info") === s.key).length;
                  return n ? <div key={s.key} style={{ flex: `${n} 1 0`, minWidth: 4, background: s.color }} /> : null;
                })}
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "4px 26px" }}>
                {SEVERITIES.map((s) => (
                  <span key={s.key}><i className="sw" style={{ background: s.color, width: 12, height: 12 }} />
                    <b className="num" style={{ fontWeight: 600 }}>{mine.filter((v) => (v.severity || "info") === s.key).length}</b> {s.name}</span>
                ))}
              </div>
              <p style={{ margin: "8px 0 0", maxWidth: "86ch" }}>
                Severity says how bad a weakness can be. The risk score also counts how likely an attack is, so a critical
                finding can still have a lower risk.
              </p>
            </div>
          </section>

          <div style={{ display: "flex", flexWrap: "wrap", gap: "28px 48px", marginTop: 26 }}>
            <section aria-label="Chosen port" style={{ flex: "1 1 400px", minWidth: 0 }}>
              {port ? (
                <>
                  <h2 className="h2">Port {port.port}, {port.software}</h2>
                  <p style={{ margin: "4px 0 14px" }}>
                    {port.count
                      ? `${port.count} finding${port.count === 1 ? "" : "s"} on this port.${port.kev ? ` ${port.kev} already used in real attacks.` : ""} The highest one:`
                      : "This port is open, but no known weakness was matched to it."}
                  </p>
                  {top && (
                    <>
                      <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 16 }}>
                        <div>
                          <div style={{ fontWeight: 600, fontSize: 18 }}>{findingName(top)}</div>
                          {top.impact && <div>{top.impact}</div>}
                        </div>
                        <div className="num" style={{ font: "600 40px/1 var(--cond)" }}>{num(top.ml_risk_score).toFixed(1)}</div>
                      </div>
                      <div style={{ marginTop: 10 }}><Breakdown reasons={top.ml_reasons} score={num(top.ml_risk_score)} /></div>
                    </>
                  )}
                </>
              ) : <p>No open port was found on this machine.</p>}
            </section>
            <section aria-label="Fix these first" style={{ flex: "1.35 1 540px", minWidth: 0 }}>
              <h2 className="h2" style={{ marginBottom: 6 }}>Fix these first</h2>
              <div className="scroll">
                <table className="tbl" style={{ minWidth: 520 }}>
                  <thead><tr>
                    <th scope="col" style={{ width: "27%" }}>Finding</th><th scope="col" style={{ width: "47%" }}>What an attacker can do</th>
                    <th scope="col" style={{ width: "11%" }}>Port</th><th scope="col" className="r" style={{ width: "15%" }}>Risk</th>
                  </tr></thead>
                  <tbody>
                    {fixFirst.map((v) => (
                      <tr key={v.id}>
                        <th scope="row" style={{ fontWeight: 600 }}>{findingName(v)}</th>
                        <td>{v.impact || v.title || ""}</td>
                        <td>{portOf(v) ?? ""}</td>
                        <td className="r num" style={{ fontWeight: 600 }}>{num(v.ml_risk_score).toFixed(1)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Link href="/vulnerabilities" style={{ display: "inline-block", padding: "12px 0", fontWeight: 600 }}>
                See all {mine.length} findings
              </Link>
            </section>
          </div>
        </>
      )}
    </>
  );
}
