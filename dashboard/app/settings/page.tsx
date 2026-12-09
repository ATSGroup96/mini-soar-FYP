"use client";
import { useEffect, useState } from "react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { Empty, Section, Badge, Note } from "@/lib/ui";
import { Network, Activity, CheckCircle2, AlertTriangle, MinusCircle, Users } from "lucide-react";

function StatusRow({ state, label, children }: { state: "ok" | "warn" | "off"; label: string; children: React.ReactNode }) {
  const icon = state === "ok" ? <CheckCircle2 size={17} className="text-low" />
    : state === "warn" ? <AlertTriangle size={17} className="text-high" />
    : <MinusCircle size={17} className="text-muted" />;
  return (
    <li className="flex gap-3 py-3">
      <span className="mt-0.5 shrink-0">{icon}</span>
      <div className="min-w-0">
        <div className="text-sm font-semibold">{label}</div>
        <div className="text-sm text-muted mt-0.5">{children}</div>
      </div>
    </li>
  );
}

// What the scores and CVE matches rest on right now (from the API /status).
function EngineCard() {
  const [h, setH] = useState<any>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.status().then(setH).catch((e: any) => setErr(e.message));
  }, []);
  return (
    <Section title={<span className="inline-flex items-center gap-2"><Activity size={16} className="text-accent-ink" /> Engine status</span>}
      sub="What the risk scores and CVE matches are based on right now.">
      {err && <Note tone="critical" title="The engine is not reachable">{err}</Note>}
      {!h && !err && <div className="text-sm text-muted">Checking…</div>}
      {h && (
        <ul className="divide-y divide-edge -my-3">
          <StatusRow state={h.model?.trained ? "ok" : "warn"} label="Risk scoring">
            {h.model?.trained
              ? <>Exploit model trained on real data (NVD, EPSS, CISA KEV), blended with EPSS
                  {h.model.metrics?.blend_w != null && ` (model share ${Math.round(h.model.metrics.blend_w * 100)}%)`}.
                  {h.model.metrics?.test_pr_auc != null && ` Test PR-AUC ${Number(h.model.metrics.test_pr_auc).toFixed(4)}.`}</>
              : <>EPSS only: the exploit model is not available{h.model?.torch_installed === false ? " (PyTorch not installed)" : ""}.</>}
          </StatusRow>
          <StatusRow state={h.intel?.cves && h.intel?.kev && h.intel?.epss && !h.intel?.stale ? "ok" : "warn"} label="CVE database">
            {h.intel?.cves ?? 0} CVEs, {h.intel?.kev ?? 0} on CISA KEV, {h.intel?.epss ?? 0} EPSS scores.
            {!(h.intel?.cves && h.intel?.kev && h.intel?.epss) && <> Run <code className="ident">run.bat update</code> to download them.</>}
            {h.intel?.stale && (
              <div className="text-high mt-1">
                {(h.intel.stale_feeds || []).map((f: string) => f.toUpperCase()).join(" and ")} not updated in the last{" "}
                {h.intel.stale_after_days ?? 7} days (KEV {fmtDay(h.intel.last_sync?.kev)}, EPSS {fmtDay(h.intel.last_sync?.epss)}).
                Run <code className="ident">run.bat update</code> so exploit data is current.
              </div>
            )}
          </StatusRow>
          <StatusRow state={h.tools?.nuclei && h.tools?.netexec ? "ok" : "warn"} label="Scan tools">
            Nuclei {h.tools?.nuclei ? "ready" : "not installed"}, NetExec {h.tools?.netexec ? "ready" : "not installed"}.
            {!(h.tools?.nuclei && h.tools?.netexec) && <> Run <code className="ident">run.bat update</code> to install them.</>}
          </StatusRow>
          <StatusRow state={h.cloud ? "ok" : "warn"} label="Cloud database">
            {h.cloud ? "Connected." : "Not connected."}
          </StatusRow>
        </ul>
      )}
    </Section>
  );
}

function fmtDay(iso?: string) {
  return iso ? new Date(iso).toLocaleDateString() : "never";
}

// FYP-1: the allow-list is shown here, read-only. It is set in .env on the engine
// (AUTHORIZED_LAB_ONLY + allowed ranges); every scan is checked against it.
function ScopeCard() {
  const [cur, setCur] = useState<any>(null);
  const [msg, setMsg] = useState("");
  useEffect(() => {
    api.getScope().then(setCur).catch((e: any) => setMsg(`Engine not reachable: ${e.message}`));
  }, []);

  return (
    <Section title={<span className="inline-flex items-center gap-2"><Network size={16} className="text-accent-ink" /> Network scope (allow-list)</span>}
      sub="Scans only ever touch these ranges. Set on the engine (.env); shown here read-only.">
      {cur && (
        <div className={`rounded-ctl border px-4 py-3 text-sm space-y-1 ${cur.authorized ? "border-low/30 bg-low/[0.06]" : "border-critical/30 bg-critical/[0.06]"}`}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted">In force now:</span>
            <span className="ident font-semibold">{cur.allowed_ranges.join(", ") || "none"}</span>
            {cur.authorized ? <Badge tone="low">Authorized</Badge> : <Badge tone="critical">Not authorized: scans blocked</Badge>}
          </div>
          <div><span className="text-muted">Never touched:</span> <span className="ident">{cur.deny_hosts.join(", ") || "-"}</span></div>
          {cur.note && <div><span className="text-muted">Authorization:</span> {cur.note}</div>}
          {!cur.env_master_switch && <div className="text-critical font-medium">AUTHORIZED_LAB_ONLY is not true in .env, so nothing can run.</div>}
        </div>
      )}
      {msg && <div className="text-sm text-critical" role="status">{msg}</div>}
    </Section>
  );
}

export default function SettingsPage() {
  const profiles = useTable<any>("profiles", { realtime: false });
  const ROLE_TONE: Record<string, "accent" | "info" | "neutral"> = { admin: "accent", analyst: "info", viewer: "neutral" };

  return (
    <div>
      <Topbar title="Settings" />
      <div className="p-4 sm:p-6 space-y-5 max-w-4xl">
        <ConfigNotice />

        <EngineCard />

        <ScopeCard />

        <Section flush title={<span className="inline-flex items-center gap-2"><Users size={16} className="text-accent-ink" /> Users and roles</span>}
          sub="Viewer can look, analyst and admin can run scans. Users are added in Supabase.">
          {profiles.rows.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th className="th">Email</th><th className="th">Role</th></tr></thead>
                <tbody>
                  {profiles.rows.map((p) => (
                    <tr key={p.id} className="row-hover">
                      <td className="td text-sm">{p.email}</td>
                      <td className="td"><Badge tone={ROLE_TONE[p.role] || "neutral"}>{p.role}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty msg="No users visible" hint="A viewer only sees their own account." />
          )}
        </Section>
      </div>
    </div>
  );
}
