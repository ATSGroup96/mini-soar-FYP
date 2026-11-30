"use client";
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Wand2, Search, ArrowRight, Clock, AlertTriangle, X } from "lucide-react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import {
  SeverityBadge, Empty, Badge, Section, Segmented, StatusBadge, TICKET_STATUS, ACTION_LABEL, actionText, Term, Note,
} from "@/lib/ui";

function slaLeft(due?: string) {
  if (!due) return { text: "–", cls: "text-muted", late: false };
  const ms = new Date(due).getTime() - Date.now();
  const h = Math.round(ms / 3.6e6);
  const human = (x: number) => (x >= 48 ? `${Math.round(x / 24)} days` : `${x} h`);
  if (ms < 0) return { text: `${human(Math.abs(h))} overdue`, cls: "text-critical", late: true };
  if (h < 8) return { text: `${human(h)} left`, cls: "text-high", late: false };
  return { text: `${human(h)} left`, cls: "text-ink/80", late: false };
}

const ACTIONS = ["block_port", "stop_service", "disable_account"] as const;
const PARAM_OF: Record<string, string> = {
  block_port: "port", stop_service: "service", disable_account: "username",
};
const PARAM_LABEL: Record<string, string> = {
  block_port: "Port number", stop_service: "Service name or port", disable_account: "Username",
};
const PARAM_HINT: Record<string, string> = {
  block_port: "e.g. 23", stop_service: "e.g. telnet", disable_account: "e.g. msfadmin",
};

function describe(a: any) {
  if (!a) return "–";
  const p = a.params || {};
  const key = PARAM_OF[a.action_type];
  const v = (key && p[key]) ?? p.port ?? "";
  return actionText(a.action_type, { ...p, [key || "port"]: v, proto: undefined });
}

// "CVE-2011-2523 on ftp:21 [KEV] (192.168.56.101)" -> parts for display
function splitTitle(t: string) {
  const ip = t.match(/\(([\d.:a-f/]+)\)\s*$/i)?.[1];
  const kev = /\[KEV\]/.test(t);
  const unconfirmed = /\[unconfirmed\]/.test(t);
  const main = t.replace(/\s*\[(KEV|unconfirmed)\]/g, "").replace(/\s*\([\d.:a-f/]+\)\s*$/i, "");
  return { main, ip, kev, unconfirmed };
}

type Filter = "active" | "overdue" | "done" | "all";
const ACTIVE = (s: string) => !["resolved", "rejected"].includes(s);

export default function TicketsPage() {
  const { rows } = useTable<any>("tickets", { orderBy: "created_at" });
  const assets = useTable<any>("assets");
  const ipOf = useMemo(() => {
    const m: Record<string, string> = {};
    assets.rows.forEach((a: any) => (m[a.id] = String(a.ip)));
    return m;
  }, [assets.rows]);

  const [active, setActive] = useState<any>(null);
  const [action, setAction] = useState<string>("block_port");
  const [value, setValue] = useState("");
  const [targetOs, setTargetOs] = useState("auto");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [preview, setPreview] = useState("");
  const [filter, setFilter] = useState<Filter>("active");
  const [q, setQ] = useState("");

  useEffect(() => {
    if (!active) return;
    const s = active.suggested_action;
    const a = s?.action_type || "block_port";
    setAction(a);
    const p = s?.params || {};
    setValue(String(p[PARAM_OF[a]] ?? ""));
    setTargetOs(p.os || "auto");
    setMsg(""); setPreview("");
  }, [active]);

  async function planFix() {
    if (!active) return;
    const ip = ipOf[active.asset_id];
    if (!ip) { setMsg("This ticket has no asset IP."); return; }
    const params: Record<string, unknown> = { ...(active.suggested_action?.params || {}) };
    Object.keys(PARAM_OF).forEach((k) => delete params[PARAM_OF[k]]);
    params[PARAM_OF[action]] = action === "block_port" ? parseInt(value, 10) : value;
    if (action === "block_port") params.proto = params.proto || "tcp";
    if (targetOs === "auto") delete params.os; else params.os = targetOs;
    setBusy(true); setMsg("");
    try {
      const r = await api.requestRemediation({
        ticket_id: active.id, asset_ip: ip, action_type: action, params,
      });
      setPreview(r.preview || "");
      setMsg("Dry-run + Fix Impact Preview created. An admin can now review and approve it with 2FA on the Remediation page.");
    } catch (e: any) {
      setMsg(`Refused: ${e.message}`);
    } finally { setBusy(false); }
  }

  const counts = {
    active: rows.filter((t) => ACTIVE(t.status)).length,
    overdue: rows.filter((t) => ACTIVE(t.status) && (t.status === "escalated" || slaLeft(t.sla_due_at).late)).length,
    done: rows.filter((t) => !ACTIVE(t.status)).length,
    all: rows.length,
  };
  const shown = rows.filter((t) => {
    const okF = filter === "all" ? true
      : filter === "done" ? !ACTIVE(t.status)
      : filter === "overdue" ? ACTIVE(t.status) && (t.status === "escalated" || slaLeft(t.sla_due_at).late)
      : ACTIVE(t.status);
    return okF && (!q || String(t.title).toLowerCase().includes(q.toLowerCase()));
  });

  const okMsg = msg && !msg.startsWith("Refused") && !msg.startsWith("This ticket");

  return (
    <div>
      <Topbar title="Tickets" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        <div className="grid xl:grid-cols-[minmax(0,1fr)_350px] gap-5 items-start">
          <Section flush title="Work queue" sub="Opened automatically after each scan. Each one has a deadline and a suggested fix.">
            <div className="flex flex-wrap items-center gap-3 px-5 pb-4">
              <Segmented<Filter> label="Show tickets" value={filter} onChange={setFilter} options={[
                { value: "active", label: "To do", count: counts.active },
                { value: "overdue", label: "Overdue", count: counts.overdue },
                { value: "done", label: "Closed", count: counts.done },
                { value: "all", label: "All", count: counts.all },
              ]} />
              <div className="relative ml-auto">
                <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
                <input className="input w-56 pl-9" placeholder="Search tickets" aria-label="Search tickets"
                  value={q} onChange={(e) => setQ(e.target.value)} />
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th className="th">Ticket</th><th className="th">Severity</th>
                    <th className="th">Status and <Term k="sla">deadline</Term></th>
                    <th className="th"><Term k="playbook">Suggested fix</Term></th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((t) => {
                    const sla = slaLeft(t.sla_due_at);
                    const tt = splitTitle(String(t.title || ""));
                    const closed = !ACTIVE(t.status);
                    return (
                      <tr key={t.id} className={`row-hover ${active?.id === t.id ? "row-active" : ""}`}>
                        <td className="td min-w-[230px]">
                          <div className="font-medium text-ink leading-snug">{tt.main}</div>
                          <div className="flex flex-wrap items-center gap-1.5 mt-1">
                            {tt.ip && <span className="ident text-xs text-muted">{tt.ip}</span>}
                            {tt.kev && <Badge tone="critical">KEV</Badge>}
                            {tt.unconfirmed && <Badge title="Check the installed version on the host first">Unconfirmed</Badge>}
                            {t.escalated && <Badge tone="critical"><AlertTriangle size={11} /> Escalated</Badge>}
                          </div>
                        </td>
                        <td className="td"><SeverityBadge level={t.severity} /></td>
                        <td className="td whitespace-nowrap">
                          <StatusBadge map={TICKET_STATUS} status={t.status} />
                          {!closed && (
                            <div className={`mt-1 text-xs flex items-center gap-1 ${sla.cls === "text-ink/80" ? "text-muted" : sla.cls + " font-medium"}`}>
                              <Clock size={12} />{sla.text}
                            </div>
                          )}
                        </td>
                        <td className="td">
                          <div className="text-sm whitespace-nowrap">{describe(t.suggested_action)}</div>
                          {!closed && (
                            <button className={`btn btn-sm mt-1.5 ${active?.id === t.id ? "btn-primary" : ""}`} onClick={() => setActive(t)}>
                              <Wand2 size={14} /> Plan fix
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {!shown.length && (
              <Empty msg={rows.length ? "No tickets in this view" : "No tickets yet"}
                hint={rows.length ? "Pick another tab above." : "They are created automatically after each scan."} />
            )}
          </Section>

          <div className="xl:sticky xl:top-[88px]">
            <Section title="Plan a fix"
              sub={active ? undefined : "Pick a ticket and press Plan fix. The suggested playbook is filled in for you."}
              actions={active ? (
                <button className="btn btn-ghost btn-sm" onClick={() => setActive(null)} aria-label="Close"><X size={15} /></button>
              ) : undefined}>
              {active ? (
                <div className="space-y-4">
                  <div className="rounded-ctl border border-edge bg-panel2 px-3 py-2.5">
                    <div className="text-sm font-medium leading-snug">{splitTitle(String(active.title)).main}</div>
                    <div className="ident text-xs text-muted mt-0.5">{ipOf[active.asset_id]?.split("/")[0] || "no IP"}</div>
                  </div>
                  {active.suggested_action?.reason && (
                    <Note tone="accent" title="Suggested by Mini-SOAR">{active.suggested_action.reason}</Note>
                  )}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="col-span-2 sm:col-span-1">
                      <label className="label" htmlFor="fx-action">Action</label>
                      <select id="fx-action" className="select w-full"
                        value={action} onChange={(e) => { setAction(e.target.value); setValue(""); }}>
                        {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABEL[a]}</option>)}
                      </select>
                    </div>
                    <div className="col-span-2 sm:col-span-1">
                      <label className="label" htmlFor="fx-value">{PARAM_LABEL[action]}</label>
                      <input id="fx-value" className="input w-full font-mono"
                        placeholder={PARAM_HINT[action]} value={value} onChange={(e) => setValue(e.target.value)} />
                    </div>
                    <div className="col-span-2">
                      <label className="label" htmlFor="fx-os">Target operating system</label>
                      <select id="fx-os" className="select w-full"
                        value={targetOs} onChange={(e) => setTargetOs(e.target.value)}>
                        <option value="auto">Detect from the scan</option>
                        <option value="linux">Linux</option>
                        <option value="windows">Windows</option>
                      </select>
                    </div>
                  </div>
                  <button className="btn btn-primary w-full" onClick={planFix} disabled={busy || !value}>
                    {busy ? "Preparing…" : "Create dry-run"}
                  </button>
                  <p className="hint -mt-2">
                    Nothing runs yet. This prepares the commands and a <Term k="dryrun">dry-run</Term> for an admin to approve.
                  </p>
                  {preview && (
                    <div>
                      <div className="text-xs font-semibold text-muted mb-1">Commands that would run</div>
                      <pre className="codebox max-h-56">{preview}</pre>
                    </div>
                  )}
                  {msg && (
                    <div className={`text-sm ${okMsg ? "text-ink/90" : "text-critical"}`} role="status">
                      {msg}
                      {preview && (
                        <Link className="mt-2 flex items-center gap-1.5 font-semibold text-accent-ink hover:underline" href="/remediation">
                          Open Remediation to approve <ArrowRight size={14} />
                        </Link>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <ol className="space-y-3 text-sm">
                  {["Plan fix on a ticket", "Create the dry-run", "Admin approves with 2FA", "Engine runs it, checks it, undoes it if it failed"].map((s, i) => (
                    <li key={s} className="flex gap-3 items-start">
                      <span className="h-6 w-6 shrink-0 rounded-full border border-edge bg-panel2 text-xs font-bold flex items-center justify-center">{i + 1}</span>
                      <span className="text-ink/85 pt-0.5">{s}</span>
                    </li>
                  ))}
                </ol>
              )}
            </Section>
          </div>
        </div>
      </div>
    </div>
  );
}
