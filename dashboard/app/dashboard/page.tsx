"use client";
import { useMemo } from "react";
import Link from "next/link";
import {
  ResponsiveContainer, ComposedChart, Area, Line, XAxis, YAxis, Tooltip, CartesianGrid,
  BarChart, Bar, Cell, Legend,
} from "recharts";
import { ArrowRight, ShieldAlert, Server, Ticket, Wrench, Radar, CheckCircle2 } from "lucide-react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { useColors } from "@/lib/theme";
import {
  StatCard, GradeBadge, SeverityBadge, KevBadge, RiskBar, Empty, Section, Badge, Term, fmtTime, type Tone,
} from "@/lib/ui";

const CHANGE_LABEL: Record<string, string> = {
  new_asset: "New device",
  port_opened: "Port opened",
  port_closed: "Port closed",
  version_changed: "Version changed",
  mac_changed: "MAC changed",
};
const CHANGE_TONE: Record<string, Tone> = {
  new_asset: "high",
  port_opened: "medium",
  port_closed: "low",
  version_changed: "info",
  mac_changed: "critical",
};

function gradeFromScore(s: number) {
  if (s >= 80) return "F";
  if (s >= 60) return "D";
  if (s >= 40) return "C";
  if (s >= 20) return "B";
  return "A";
}

const GRADE_WORDS: Record<string, string> = {
  A: "low risk", B: "minor risk", C: "moderate risk", D: "high risk", F: "critical risk",
};

export default function DashboardPage() {
  const assets = useTable<any>("assets", { orderBy: "risk_score" });
  const vulns = useTable<any>("vulnerabilities", { orderBy: "ml_risk_score", limit: 5000 });
  const tickets = useTable<any>("tickets");
  const remediations = useTable<any>("remediations", { orderBy: "created_at" });
  // risk-trend tracking: one row per host and one for the whole network (asset_id = null)
  // after every scan. Both tables arrive with database migration 004.
  const history = useTable<any>("risk_history", { orderBy: "created_at", ascending: true, limit: 1000 });
  const changes = useTable<any>("asset_changes", { orderBy: "created_at", limit: 12 });
  const c = useColors();

  // only devices that have a score count (after "clear-results" none have one yet)
  const scored = useMemo(() => assets.rows.filter((x) => x.risk_score != null), [assets.rows]);
  const netScore = useMemo(() => {
    if (!scored.length) return 0;
    return scored.reduce((s, x) => s + (Number(x.risk_score) || 0), 0) / scored.length;
  }, [scored]);

  // only findings that are still open count toward the live posture
  const openVulns = useMemo(
    () => vulns.rows.filter((v) => (v.status || "open") === "open"),
    [vulns.rows]
  );
  const kevCount = openVulns.filter((v) => v.in_kev).length;
  const criticalCount = openVulns.filter((v) => (v.severity || "") === "critical").length;
  const rogueCount = assets.rows.filter((a) => a.is_rogue).length;
  const openTickets = tickets.rows.filter((t) => !["resolved", "rejected"].includes(t.status)).length;
  const escalated = tickets.rows.filter((t) => t.status === "escalated" || (t.escalated && !["resolved", "rejected"].includes(t.status))).length;
  const awaiting = remediations.rows.filter((r) => r.status === "dry_run").length;
  const grade = gradeFromScore(netScore);

  const trend = useMemo(() => {
    return history.rows
      .filter((h: any) => h.asset_id == null)
      .slice(-30)
      .map((h: any) => ({
        t: (h.created_at || "").slice(5, 16).replace("T", " "),
        risk: Number(h.risk_score) || 0,
        vulns: h.open_vulns || 0,
        grade: h.risk_grade || "",
      }));
  }, [history.rows]);

  const ipOf = useMemo(() => {
    const m: Record<string, string> = {};
    assets.rows.forEach((a: any) => { m[a.id] = a.ip; });
    return m;
  }, [assets.rows]);

  // one row per CVE, confirmed matches first
  const topVulns = useMemo(() => {
    const seen = new Set<string>();
    const sorted = [...openVulns].sort(
      (a, b) =>
        Number(b.confidence !== "version-unconfirmed") - Number(a.confidence !== "version-unconfirmed") ||
        (b.ml_risk_score || 0) - (a.ml_risk_score || 0)
    );
    const id = (v: any) => v.cve_id || v.finding_key || v.id;
    return sorted.filter((v) => (seen.has(id(v)) ? false : (seen.add(id(v)), true))).slice(0, 8);
  }, [openVulns]);
  const sevData = ["critical", "high", "medium", "low", "info"].map((s) => ({
    sev: s.charAt(0).toUpperCase() + s.slice(1),
    key: s,
    n: openVulns.filter((v) => (v.severity || "info") === s).length,
  }));
  const SEV_FILL: Record<string, string> = {
    critical: c.critical, high: c.high, medium: c.medium, low: c.low, info: c.info,
  };
  const tooltipStyle = { background: c.panel, border: `1px solid ${c.edge}`, borderRadius: 8, color: c.ink, fontSize: 12 };

  // the jobs waiting for a person, most urgent first
  const todo = [
    awaiting > 0 && { icon: Wrench, tone: "high" as Tone, href: "/remediation",
      text: `${awaiting} planned ${awaiting === 1 ? "fix is" : "fixes are"} waiting for admin approval` },
    escalated > 0 && { icon: Ticket, tone: "critical" as Tone, href: "/tickets",
      text: `${escalated} ${escalated === 1 ? "ticket is" : "tickets are"} past the deadline (escalated)` },
    kevCount > 0 && { icon: ShieldAlert, tone: "critical" as Tone, href: "/vulnerabilities",
      text: `${kevCount} open ${kevCount === 1 ? "finding is" : "findings are"} actively exploited in the wild (KEV)` },
    rogueCount > 0 && { icon: Server, tone: "high" as Tone, href: "/assets",
      text: `${rogueCount} ${rogueCount === 1 ? "device is" : "devices are"} not authorized yet` },
    openTickets > 0 && { icon: Ticket, tone: "info" as Tone, href: "/tickets",
      text: `${openTickets} open ${openTickets === 1 ? "ticket" : "tickets"} with a suggested fix` },
  ].filter(Boolean) as { icon: any; tone: Tone; href: string; text: string }[];

  const DOT: Record<string, string> = { critical: "bg-critical", high: "bg-high", info: "bg-info" };

  return (
    <div>
      <Topbar title="Overview" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />

        {/* posture + what needs attention */}
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)]">
          <section className="bg-panel border border-edge rounded-card p-6 flex flex-col sm:flex-row gap-6">
            <GradeBadge grade={scored.length ? grade : null} size="lg" />
            <div className="min-w-0">
              <div className="text-sm text-muted">Network security grade</div>
              <div className="font-display text-3xl font-semibold leading-tight mt-1">
                {scored.length ? `Grade ${grade}: ${GRADE_WORDS[grade]}` : "No scan results yet"}
              </div>
              <p className="text-sm text-ink/80 mt-2 leading-relaxed max-w-[60ch]">
                {scored.length ? (
                  <>
                    Average host risk is <b>{netScore.toFixed(0)} of 100</b> across {scored.length}{" "}
                    {scored.length === 1 ? "device" : "devices"}, with {openVulns.length} open findings.
                    {criticalCount > 0 && <> {criticalCount} of them are critical.</>}
                  </>
                ) : (
                  <>Press <b>Run scan</b> to discover the devices in the authorized scope.</>
                )}
              </p>
              <div className="mt-4 flex flex-wrap gap-2">
                <Link href="/prioritization" className="btn btn-primary btn-sm">See what to fix first <ArrowRight size={14} /></Link>
                <Link href="/vulnerabilities" className="btn btn-sm">All findings</Link>
              </div>
            </div>
          </section>

          <Section title="Needs attention" sub={todo.length ? "Jobs waiting for someone, most urgent first." : undefined}>
            {todo.length ? (
              <ul className="divide-y divide-edge -my-2">
                {todo.map((t) => (
                  <li key={t.text}>
                    <Link href={t.href} className="group flex items-center gap-3 py-2.5">
                      <span className={`h-2 w-2 rounded-full shrink-0 ${DOT[t.tone] || "bg-high"}`} aria-hidden />
                      <t.icon size={16} className="text-muted shrink-0" />
                      <span className="text-sm flex-1">{t.text}</span>
                      <ArrowRight size={15} className="text-muted group-hover:text-accent-ink shrink-0" />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <div className="flex items-center gap-3 text-sm text-low">
                <CheckCircle2 size={18} /> Nothing is waiting. Run a scan to check again.
              </div>
            )}
          </Section>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard label="Devices" value={assets.rows.length} icon={<Server size={15} />}
            sub={rogueCount ? <span className="text-high font-medium">{rogueCount} not authorized</span> : "all authorized"}
            tone="default" />
          <StatCard label="On CISA KEV" term="kev" value={kevCount} tone={kevCount ? "critical" : "low"}
            sub="exploited in the wild" />
          <StatCard label="Critical findings" value={criticalCount} tone={criticalCount ? "critical" : "low"}
            sub={`of ${openVulns.length} open`} />
          <StatCard label="Open tickets" value={openTickets} tone={openTickets ? "high" : "low"} icon={<Ticket size={15} />}
            sub={escalated ? <span className="text-critical font-medium">{escalated} past deadline</span> : "none overdue"} />
        </div>

        <div className="grid lg:grid-cols-3 gap-5">
          <Section className="lg:col-span-2" title="Risk trend"
            sub="Network average risk (0-100, left) and open findings (right) after each scan. Going down = fixes are working.">
            {trend.length ? (
              <ResponsiveContainer width="100%" height={250}>
                <ComposedChart data={trend} margin={{ top: 4, right: 4, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={c.accent} stopOpacity={0.3} />
                      <stop offset="100%" stopColor={c.accent} stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke={c.edge} vertical={false} />
                  <XAxis dataKey="t" stroke={c.muted} fontSize={11} tickLine={false} />
                  <YAxis yAxisId="risk" stroke={c.muted} fontSize={11} domain={[0, 100]} tickLine={false} />
                  <YAxis yAxisId="n" orientation="right" stroke={c.muted} fontSize={11} tickLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: 12, color: c.muted }} />
                  <Area yAxisId="risk" type="monotone" dataKey="risk" stroke={c.accent} strokeWidth={2} fill="url(#g)" name="Network risk" />
                  <Line yAxisId="n" type="monotone" dataKey="vulns" stroke={c.high} strokeWidth={2} dot={false} name="Open findings" />
                </ComposedChart>
              </ResponsiveContainer>
            ) : (
              <Empty msg={history.error ? "Risk history is not stored yet" : "No risk history yet"}
                hint={history.error
                  ? "Run supabase/migrations/004_trend_changes.sql once in Supabase."
                  : "Each scan adds a point. Run a scan to start the trend."} />
            )}
          </Section>
          <Section title="Open findings by severity">
            {vulns.rows.length ? (
              <ResponsiveContainer width="100%" height={250}>
                <BarChart data={sevData} margin={{ top: 4, right: 4, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={c.edge} vertical={false} />
                  <XAxis dataKey="sev" stroke={c.muted} fontSize={11} tickLine={false} />
                  <YAxis stroke={c.muted} fontSize={11} allowDecimals={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: c.panel2 }} />
                  <Bar dataKey="n" name="Findings" radius={[4, 4, 0, 0]}>
                    {sevData.map((d) => (
                      <Cell key={d.key} fill={SEV_FILL[d.key]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <Empty msg="No findings yet" hint="They appear after the first scan." />
            )}
          </Section>
        </div>

        <div className="grid xl:grid-cols-2 gap-5">
          <Section flush title="Top risks" sub="Highest ML risk first, one row per CVE. Confirmed versions come first."
            actions={<Link href="/vulnerabilities" className="btn btn-ghost btn-sm">All findings <ArrowRight size={14} /></Link>}>
            {topVulns.length ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th className="th">Finding</th><th className="th">Severity</th>
                      <th className="th"><Term k="epss">EPSS</Term></th><th className="th"><Term k="ml">ML risk</Term></th>
                    </tr>
                  </thead>
                  <tbody>
                    {topVulns.map((v) => (
                      <tr key={v.id} className="row-hover">
                        <td className="td">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="ident font-medium">{v.cve_id || v.title || v.finding_key}</span>
                            <KevBadge on={v.in_kev} />
                            {v.source && v.source !== "cve" && <Badge tone="info">{v.source}</Badge>}
                            {v.confidence === "version-unconfirmed" && <Badge>unconfirmed</Badge>}
                          </div>
                          <div className="text-xs text-muted mt-0.5">
                            {ipOf[v.asset_id] ? <span className="ident text-xs">{String(ipOf[v.asset_id]).split("/")[0]}</span> : null}
                            {v.cvss_score != null && <span className="ml-2">CVSS {v.cvss_score}</span>}
                          </div>
                        </td>
                        <td className="td"><SeverityBadge level={v.severity} /></td>
                        <td className="td tabular-nums">{v.epss_score != null ? (v.epss_score * 100).toFixed(1) + "%" : "–"}</td>
                        <td className="td"><RiskBar score={v.ml_risk_score} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty msg="No findings yet" />
            )}
          </Section>

          <Section flush title="Recent changes" sub="What changed on the network between scans (change detection).">
            {changes.rows.length ? (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th className="th">When</th><th className="th">Device</th>
                      <th className="th">Change</th><th className="th">Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {changes.rows.map((ch: any) => (
                      <tr key={ch.id} className="row-hover">
                        <td className="td text-xs text-muted whitespace-nowrap">{fmtTime(ch.created_at)}</td>
                        <td className="td"><span className="ident">{ipOf[ch.asset_id] ? String(ipOf[ch.asset_id]).split("/")[0] : "–"}</span></td>
                        <td className="td">
                          <Badge tone={CHANGE_TONE[ch.kind] || "info"}>{CHANGE_LABEL[ch.kind] || ch.kind}</Badge>
                        </td>
                        <td className="td text-sm">
                          {ch.port != null && <span className="ident">port {ch.port} </span>}
                          {ch.detail?.service && <span className="text-muted">({ch.detail.service}) </span>}
                          {ch.detail?.from && <span className="text-muted">{ch.detail.from} → {ch.detail.to}</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty msg={changes.error ? "Changes are not stored yet" : "No changes recorded yet"}
                hint={changes.error
                  ? "Run supabase/migrations/004_trend_changes.sql once in Supabase."
                  : "Changes appear from the second scan of a device."}
                action={!changes.error ? <span className="inline-flex items-center gap-1.5 text-xs text-muted"><Radar size={14} /> Use Run scan above</span> : undefined} />
            )}
          </Section>
        </div>
      </div>
    </div>
  );
}
