"use client";
// Dependency-based patch prioritization: component risk (CRS = CCS x CVS), ranked
// fixes, comparison with the paper's own CVSS-only formula, and how accurate the
// Fix Impact Previews of executed fixes were. Adapted from Jiang et al. (2024)
// without building a digital twin.
import { useEffect, useState } from "react";
import { RefreshCw, Eye, Trash2, EyeOff, Plus } from "lucide-react";
import { api } from "@/lib/api";
import { Empty, Section, Segmented, Badge, Term, Note, StatCard } from "@/lib/ui";

const RULES = ["network", "data", "interaction", "embedding"];
const RULE_HELP: Record<string, string> = {
  network: "Network: other hosts log in to it (e.g. a domain controller)",
  data: "Data: reads or writes its data (e.g. a web app and its database)",
  interaction: "Interaction: calls it to do its job",
  embedding: "Embedding: runs on it (a service on its operating system)",
};

function FixList({ rows, showRemoves, onPreview }: {
  rows: any[]; showRemoves?: boolean; onPreview?: (ip: string, fix: any) => void;
}) {
  if (!rows?.length) return <Empty msg="Nothing to fix" hint="No fix would lower the network's risk." />;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th className="th w-12">Rank</th><th className="th">Fix</th>
            <th className="th">Risk removed (<Term k="crs">CRS</Term>)</th>
            {showRemoves && <th className="th">Removes</th>}
            {onPreview && <th className="th"><span className="sr-only">Preview</span></th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r: any) => (
            <tr key={`${r.ip}-${r.label}`} className="row-hover">
              <td className="td">
                <span className={`inline-flex h-7 w-7 items-center justify-center rounded-full text-xs font-bold ${
                  r.rank <= 3 ? "bg-accent text-on-accent" : "bg-panel2 border border-edge text-muted"}`}>
                  {r.rank}
                </span>
              </td>
              <td className="td min-w-[220px]">
                <div className="font-medium">{r.label}</div>
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <span className="ident text-xs text-muted">{r.ip}</span>
                  {r.executable ? (
                    <Badge tone="low" title="Mini-SOAR can run this fix for you, with an automatic undo">Automatic playbook</Badge>
                  ) : (
                    <Badge title="Needs a person, e.g. install the vendor update">Manual</Badge>
                  )}
                </div>
              </td>
              <td className="td whitespace-nowrap">
                <div className="text-low font-semibold tabular-nums">-{r.drop} <span className="text-xs font-normal text-muted">network</span></div>
                <div className="text-xs text-muted tabular-nums mt-0.5" title="This device's own risk before and after">
                  device {r.host_crs_before} → <span className={r.host_crs_after < r.host_crs_before ? "text-low font-semibold" : ""}>{r.host_crs_after}</span>
                </div>
              </td>
              {showRemoves && (
                <td className="td">
                  <div className="flex flex-wrap gap-1">
                    {r.removes?.kev ? <Badge tone="critical">{r.removes.kev} KEV</Badge> : null}
                    {r.removes?.default_creds ? <Badge tone="high">{r.removes.default_creds} default pw</Badge> : null}
                    {r.removes?.findings ? <Badge>{r.removes.findings} findings</Badge> : null}
                  </div>
                </td>
              )}
              {onPreview && (
                <td className="td text-right">
                  <button className="btn btn-sm" onClick={() => onPreview(r.ip, r.fix)}><Eye size={14} /> Preview</button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

type Tab = "components" | "dependencies" | "checks";

export default function PrioritizationPanel({ onPreview, reloadKey = 0 }: {
  onPreview?: (ip: string, fix: any) => void; reloadKey?: number;
}) {
  const [t, setT] = useState<any>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const [dep, setDep] = useState({ from: "", to: "", rule: "network", note: "" });
  const [showBase, setShowBase] = useState(false);
  const [tab, setTab] = useState<Tab>("components");

  function load() {
    api.prioritization().then((x) => { setT(x); setErr(""); }).catch((e) => setErr(e.message));
  }
  useEffect(load, [reloadKey]);

  async function addDep(enabled = true, from = dep.from, to = dep.to, rule = dep.rule) {
    setMsg("");
    try {
      await api.setDependency({
        from_component: from.trim(), to_component: to.trim(), rule, enabled, note: dep.note,
      });
      setMsg(enabled ? "Dependency saved." : "Automatic dependency hidden.");
      setDep({ from: "", to: "", rule: "network", note: "" });
      load();
    } catch (e: any) { setMsg(e.message); }
  }

  async function removeDep(id: string) {
    setMsg("");
    try {
      await api.removeDependency(id);
      load();
    } catch (e: any) { setMsg(e.message); }
  }

  if (err) return <Note tone="critical" title="Patch prioritization is not available">{err}</Note>;
  if (!t) return <Section><div className="text-sm text-muted">Working out the ranking…</div></Section>;

  const acc = t.accuracy || {};
  const cmp = t.comparison || {};
  const comps = t.improved?.components || [];
  const deps = t.improved?.dependencies || [];
  const k = cmp.k ?? 5;

  return (
    <div className="space-y-5">
      {!t.ready && (
        <Note tone="high" title="Running with default settings">
          Run <span className="ident">{t.migration}</span> in Supabase to save asset importance, manual
          dependencies and fix previews.
        </Note>
      )}

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        <StatCard label="Network risk" term="crs" value={t.improved?.network_avg ?? "–"}
          sub={`average device risk (total ${t.improved?.network_total ?? "–"})`} />
        <StatCard label="Prediction accuracy" value={acc.accuracy_pct != null ? `${acc.accuracy_pct}%` : "–"}
          tone={acc.accuracy_pct != null && acc.accuracy_pct >= 80 ? "low" : "default"}
          sub={acc.checked ? `${acc.matched} of ${acc.checked} fixes came out as predicted` : "no fix checked by a re-scan yet"} />
        <StatCard label={`Dangerous fixes in top ${k}: ours`} value={cmp.ours?.dangerous_in_top_k ?? "–"} tone="low"
          sub={`first one at rank ${cmp.ours?.first_dangerous_rank ?? "–"}`} />
        <StatCard label={`Dangerous fixes in top ${k}: paper`} value={cmp.baseline?.dangerous_in_top_k ?? "–"}
          sub={`first one at rank ${cmp.baseline?.first_dangerous_rank ?? "–"}, ${cmp.overlap ?? 0} in common`} />
      </div>
      {cmp.note && <p className="text-xs text-muted -mt-2">{cmp.note} The more of them near the top, the better the ranking.</p>}

      <Section flush
        title={showBase ? "Fix order: the paper's baseline (CVSS only)" : "Fix order: our model"}
        sub={showBase
          ? "Jiang et al. (2024) score components with CVSS alone. Shown for comparison."
          : "Biggest risk reduction first. Our model adds EPSS, KEV, default passwords and asset importance."}
        actions={
          <>
            <Segmented<"ours" | "paper"> label="Ranking" value={showBase ? "paper" : "ours"}
              onChange={(v) => setShowBase(v === "paper")}
              options={[{ value: "ours", label: "Our model" }, { value: "paper", label: "Paper baseline" }]} />
            <button className="btn btn-sm" onClick={load} title="Work out the ranking again"><RefreshCw size={14} /> Refresh</button>
          </>
        }>
        <FixList rows={showBase ? t.baseline_ranking : t.ranking} showRemoves onPreview={onPreview} />
      </Section>

      <Section flush title="How the ranking is worked out"
        sub={<>Component risk <Term k="crs">CRS</Term> = <Term k="ccs">CCS</Term> × <Term k="cvs">CVS</Term>, for every component of every device.</>}
        actions={
          <Segmented<Tab> label="Model details" value={tab} onChange={setTab} options={[
            { value: "components", label: "Components", count: comps.length },
            { value: "dependencies", label: "Dependencies", count: deps.length },
            { value: "checks", label: "Prediction checks", count: t.recent_checks?.length || 0 },
          ]} />
        }>
        {tab === "components" && (comps.length ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="th">Component</th><th className="th">Importance</th>
                  <th className="th">Depend on it</th><th className="th"><Term k="ccs">CCS</Term></th>
                  <th className="th"><Term k="cvs">CVS</Term></th><th className="th"><Term k="crs">CRS</Term></th>
                </tr>
              </thead>
              <tbody>
                {comps.slice(0, 20).map((c: any) => (
                  <tr key={c.id} className="row-hover">
                    <td className="td">
                      <div className="font-medium">{c.name}</div>
                      <div className="ident text-xs text-muted">{c.id}</div>
                    </td>
                    <td className="td text-sm capitalize">{c.importance}</td>
                    <td className="td tabular-nums">{c.dependents}</td>
                    <td className="td tabular-nums">{c.ccs}</td>
                    <td className="td tabular-nums">{c.cvs}</td>
                    <td className="td tabular-nums font-semibold">{c.crs}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {comps.length > 20 && <div className="px-5 py-2 text-xs text-muted border-t border-edge">Showing the 20 riskiest of {comps.length}.</div>}
          </div>
        ) : <Empty msg="No components yet" hint="Run a scan." />)}

        {tab === "dependencies" && (
          <div>
            {deps.length ? (
              <div className="table-wrap max-h-[420px] overflow-y-auto">
                <table>
                  <thead>
                    <tr>
                      <th className="th">This component</th><th className="th">depends on</th>
                      <th className="th">Rule</th><th className="th">Added by</th>
                      <th className="th"><span className="sr-only">Action</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {deps.map((d: any) => (
                      <tr key={`${d.from}-${d.to}`} className="row-hover">
                        <td className="td"><span className="ident text-xs">{d.from}</span></td>
                        <td className="td"><span className="ident text-xs">{d.to}</span></td>
                        <td className="td text-sm"><span title={RULE_HELP[d.rule]} className="capitalize">{d.rule}</span></td>
                        <td className="td text-sm text-muted">{d.source === "manual" ? "Admin" : "Automatic"}</td>
                        <td className="td text-right">
                          {d.source === "manual" && d.id ? (
                            <button className="btn btn-sm" onClick={() => removeDep(d.id)}><Trash2 size={13} /> Remove</button>
                          ) : (
                            <button className="btn btn-sm" onClick={() => addDep(false, d.from, d.to, d.rule)}
                              title="Ignore this automatic dependency"><EyeOff size={13} /> Hide</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty msg="No dependencies yet" />}
            <form className="border-t border-edge px-5 py-4 bg-panel2/50" onSubmit={(e) => { e.preventDefault(); if (dep.from && dep.to) addDep(true); }}>
              <div className="text-sm font-semibold">Add a dependency (admin)</div>
              <div className="hint mt-0.5 mb-3">Component id is <span className="ident">IP|os</span> or <span className="ident">IP|port</span>, e.g. <span className="ident">192.168.56.101|80</span></div>
              <div className="flex flex-wrap gap-2 items-end">
                <div>
                  <label className="label" htmlFor="dep-from">This component</label>
                  <input id="dep-from" className="input w-48 font-mono text-[13px]" placeholder="192.168.56.102|80" value={dep.from}
                    onChange={(e) => setDep({ ...dep, from: e.target.value })} />
                </div>
                <div>
                  <label className="label" htmlFor="dep-to">depends on</label>
                  <input id="dep-to" className="input w-48 font-mono text-[13px]" placeholder="192.168.56.101|3306" value={dep.to}
                    onChange={(e) => setDep({ ...dep, to: e.target.value })} />
                </div>
                <div>
                  <label className="label" htmlFor="dep-rule">Rule</label>
                  <select id="dep-rule" className="select" value={dep.rule} onChange={(e) => setDep({ ...dep, rule: e.target.value })}
                    title={RULE_HELP[dep.rule]}>
                    {RULES.map((r) => <option key={r} value={r}>{r.charAt(0).toUpperCase() + r.slice(1)}</option>)}
                  </select>
                </div>
                <button type="submit" className="btn btn-primary" disabled={!dep.from || !dep.to}><Plus size={15} /> Add</button>
              </div>
              <div className="hint">{RULE_HELP[dep.rule]}</div>
              {msg && <div className="text-sm mt-2" role="status">{msg}</div>}
            </form>
          </div>
        )}

        {tab === "checks" && (t.recent_checks?.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th className="th">Fix</th><th className="th">Device</th><th className="th">Predicted</th><th className="th">Actual</th><th className="th">Result</th></tr>
              </thead>
              <tbody>
                {t.recent_checks.map((c: any) => (
                  <tr key={c.remediation_id} className="row-hover">
                    <td className="td text-sm">{c.action} <span className="ident text-xs text-muted">{JSON.stringify(c.params)}</span></td>
                    <td className="td"><span className="ident">{c.ip}</span></td>
                    <td className="td tabular-nums">{c.result.predicted_crs}</td>
                    <td className="td tabular-nums">{c.result.actual_crs}</td>
                    <td className="td">
                      {c.result.match ? <Badge tone="low">As predicted</Badge> : <Badge tone="critical">Missed</Badge>}
                      {c.result.misses?.length ? <div className="text-xs text-critical mt-1">{c.result.misses.join(", ")}</div> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty msg="No fix has been checked yet" hint="After a fix runs, the next scan compares the real result with its preview." />)}
        <div className="px-5 py-3 border-t border-edge text-xs text-muted">Method adapted from {t.paper}.</div>
      </Section>
    </div>
  );
}
