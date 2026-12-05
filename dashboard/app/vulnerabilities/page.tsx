"use client";
import { useState, useMemo, Fragment } from "react";
import { Search, ChevronRight, Eye, X, Plus } from "lucide-react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { getSupabase } from "@/lib/supabaseClient";
import { SeverityBadge, KevBadge, RiskBar, Empty, Badge, Section, Term, ipOnly } from "@/lib/ui";

const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;

// CVE watchlist: CVEs the team wants an alert for the moment a scan finds them.
function WatchlistCard({ rows, error, reload }: { rows: any[]; error: string | null; reload: () => void }) {
  const [cve, setCve] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const id = cve.trim().toUpperCase();

  function explain(e: { code?: string; message: string }) {
    if (e.code === "23505") return "That CVE is already on the watchlist.";
    if (/row-level security/i.test(e.message)) return "Only analysts and admins can change the watchlist.";
    return e.message;
  }

  async function add() {
    const sb = getSupabase();
    if (!sb || !CVE_ID.test(id)) return;
    setBusy(true);
    const { error: e } = await sb.from("cve_watchlist").insert({ cve_id: id, note: note.trim() || null });
    setBusy(false);
    if (e) { setMsg(explain(e)); return; }
    setMsg(`${id} added. You get an alert (and a ticket) when a scan finds it.`);
    setCve(""); setNote("");
    reload();
  }

  async function remove(rowId: string, cveId: string) {
    const sb = getSupabase();
    if (!sb) return;
    const { error: e } = await sb.from("cve_watchlist").delete().eq("id", rowId);
    setMsg(e ? explain(e) : `${cveId} removed.`);
    reload();
  }

  return (
    <Section
      title={<span className="inline-flex items-center gap-2"><Eye size={16} className="text-accent-ink" /> CVE watchlist</span>}
      sub="Add a CVE you are worried about. When any scan finds it you get an alert and a ticket, whatever its score.">
      <form className="flex flex-wrap gap-2 items-end" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <div>
          <label className="label" htmlFor="wl-cve">CVE id</label>
          <input id="wl-cve" className="input w-48 font-mono" placeholder="CVE-2011-2523"
            value={cve} onChange={(e) => setCve(e.target.value)} />
        </div>
        <div className="flex-1 min-w-[12rem]">
          <label className="label" htmlFor="wl-note">Why it matters <span className="font-normal text-muted">(optional)</span></label>
          <input id="wl-note" className="input w-full" placeholder="e.g. used in the latest ransomware campaign"
            value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} />
        </div>
        <button type="submit" className="btn btn-primary" disabled={busy || !CVE_ID.test(id)}>
          <Plus size={15} /> Add to watchlist
        </button>
      </form>
      {cve && !CVE_ID.test(id) && <div className="hint">Format: CVE-year-number, e.g. CVE-2017-7494.</div>}
      {msg && <div className="text-sm text-ink/80 mt-2" role="status">{msg}</div>}
      {error && <div className="text-sm text-critical mt-2">{error}</div>}
      {rows.length > 0 && (
        <div className="flex flex-wrap gap-2 mt-4">
          {rows.map((w) => (
            <span key={w.id} className="inline-flex items-center gap-1 h-8 pl-3 pr-1 rounded-full border border-accent/30 bg-accent/10 text-sm"
              title={w.note || ""}>
              <span className="ident text-accent-ink font-medium">{w.cve_id}</span>
              {w.note && <span className="text-xs text-muted ml-1 max-w-[16rem] truncate">{w.note}</span>}
              <button className="ml-1 h-6 w-6 rounded-full inline-flex items-center justify-center text-muted hover:text-critical hover:bg-critical/10"
                aria-label={`Remove ${w.cve_id}`} onClick={() => remove(w.id, w.cve_id)}>
                <X size={13} />
              </button>
            </span>
          ))}
        </div>
      )}
    </Section>
  );
}

// "Vulnerable version confirmed (+12.3)" -> { text, value }
function parseReason(r: string) {
  const m = r.match(/^(.*)\(([+-]?\d+(?:\.\d+)?)\)\s*$/);
  return m ? { text: m[1].trim(), value: Number(m[2]) } : { text: r, value: null as number | null };
}

function Reasons({ reasons }: { reasons: string[] }) {
  const parsed = reasons.map(parseReason);
  const max = Math.max(1, ...parsed.map((p) => Math.abs(p.value || 0)));
  return (
    <ul className="space-y-1.5">
      {parsed.map((p, i) => (
        <li key={i} className="grid grid-cols-[minmax(0,1fr)_120px_48px] items-center gap-3 text-sm">
          <span className="text-ink/90">{p.text}</span>
          {p.value != null ? (
            <>
              <span className="h-2 rounded-full bg-panel2 border border-edge overflow-hidden">
                <span className={`block h-full ${p.value >= 0 ? "bg-critical/70" : "bg-low/70"}`}
                  style={{ width: `${(Math.abs(p.value) / max) * 100}%` }} />
              </span>
              <span className={`text-right tabular-nums font-semibold ${p.value >= 0 ? "text-critical" : "text-low"}`}>
                {p.value > 0 ? "+" : ""}{p.value}
              </span>
            </>
          ) : <span className="col-span-2" />}
        </li>
      ))}
    </ul>
  );
}

const TOOL_LABEL: Record<string, string> = { cve: "Nmap + CVE match", nuclei: "Nuclei", netexec: "NetExec" };

export default function VulnPage() {
  const { rows } = useTable<any>("vulnerabilities", { orderBy: "ml_risk_score", limit: 1000 });
  const watch = useTable<any>("cve_watchlist", { orderBy: "created_at" });
  const assets = useTable<any>("assets");
  const services = useTable<any>("services", { limit: 2000 });
  const watched = new Set(watch.rows.map((w) => w.cve_id));
  const [kevOnly, setKevOnly] = useState(false);
  const [source, setSource] = useState("all");
  const [showClosed, setShowClosed] = useState(false);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [limit, setLimit] = useState(100);   // long lists are shown 100 rows at a time

  const ipOf = useMemo(() => {
    const m: Record<string, string> = {};
    assets.rows.forEach((a: any) => { m[a.id] = ipOnly(a.ip); });
    return m;
  }, [assets.rows]);
  const svcOf = useMemo(() => {
    const m: Record<string, any> = {};
    services.rows.forEach((s: any) => { m[s.id] = s; });
    return m;
  }, [services.rows]);

  const filtered = rows.filter(
    (v) =>
      (!kevOnly || v.in_kev) &&
      (showClosed || (v.status || "open") === "open") &&
      (source === "all" || (v.source || "cve") === source) &&
      (!q || [v.cve_id, v.title, v.finding_key].some((x) => x?.toLowerCase().includes(q.toLowerCase())))
  );

  return (
    <div>
      <Topbar title="Vulnerabilities" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        <WatchlistCard rows={watch.rows} error={watch.error} reload={watch.reload} />

        <Section flush title={`${filtered.length} ${filtered.length === 1 ? "finding" : "findings"}`}
          sub="Highest risk first. Click a row to see why it got its score.">
          <div className="flex flex-wrap gap-3 items-center px-5 pb-4">
            <div className="relative">
              <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
              <input
                className="input w-64 pl-9"
                placeholder="Search CVE or finding"
                aria-label="Search findings"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </div>
            <select className="select" aria-label="Which tool found it"
              value={source} onChange={(e) => setSource(e.target.value)} title="Which tool found it">
              <option value="all">All tools</option>
              <option value="cve">Nmap + CVE match</option>
              <option value="nuclei">Nuclei</option>
              <option value="netexec">NetExec</option>
            </select>
            <label className={`inline-flex items-center gap-2 h-9 px-3 rounded-ctl border text-sm cursor-pointer ${kevOnly ? "border-critical/40 bg-critical/10 text-critical font-medium" : "border-edge text-ink/80"}`}>
              <input type="checkbox" className="check" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
              Only exploited (KEV)
            </label>
            <label className={`inline-flex items-center gap-2 h-9 px-3 rounded-ctl border text-sm cursor-pointer ${showClosed ? "border-low/40 bg-low/10 text-low font-medium" : "border-edge text-ink/80"}`}>
              <input type="checkbox" className="check" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} />
              Include fixed
            </label>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="th w-8"><span className="sr-only">Details</span></th>
                  <th className="th">Finding</th>
                  <th className="th">Where</th>
                  <th className="th">Severity</th>
                  <th className="th"><Term k="cvss">CVSS</Term></th>
                  <th className="th"><Term k="epss">EPSS</Term></th>
                  <th className="th"><Term k="ml">ML risk</Term></th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, limit).map((v) => {
                  const isOpen = open === v.id;
                  const svc = svcOf[v.service_id];
                  return (
                    <Fragment key={v.id}>
                      <tr className={`row-hover cursor-pointer ${isOpen ? "row-active" : ""}`}
                        onClick={() => setOpen(isOpen ? null : v.id)} aria-expanded={isOpen}>
                        <td className="td pr-0 text-muted">
                          <ChevronRight size={16} className={`transition-transform ${isOpen ? "rotate-90 text-accent-ink" : ""}`} />
                        </td>
                        <td className="td">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="ident font-semibold">{v.cve_id || v.title || v.finding_key}</span>
                            <KevBadge on={v.in_kev} />
                            {v.source && v.source !== "cve" && (
                              <Badge tone="info" title={v.cve_id && v.title ? v.title : v.finding_key}>{TOOL_LABEL[v.source] || v.source}</Badge>
                            )}
                            {watched.has(v.cve_id) && <Badge tone="accent">Watchlist</Badge>}
                            {v.confidence === "version-unconfirmed" && (
                              <Badge title="nmap could not prove the installed version is affected. Check the host before fixing.">Unconfirmed</Badge>
                            )}
                            {v.status && v.status !== "open" && <Badge tone="low">{v.status === "remediated" ? "Fixed" : v.status}</Badge>}
                          </div>
                          {v.cve_id && v.title && v.title !== v.cve_id && (
                            <div className="text-xs text-muted mt-0.5 max-w-[48ch] truncate">{v.title}</div>
                          )}
                        </td>
                        <td className="td whitespace-nowrap">
                          <span className="ident">{ipOf[v.asset_id] || "–"}</span>
                          {svc?.port != null && <span className="text-muted ident">:{svc.port}</span>}
                          {svc?.service_name && <div className="text-xs text-muted">{svc.service_name}</div>}
                        </td>
                        <td className="td"><SeverityBadge level={v.severity} /></td>
                        <td className="td tabular-nums">{v.cvss_score ?? "–"}</td>
                        <td className="td tabular-nums">{v.epss_score != null ? (v.epss_score * 100).toFixed(1) + "%" : "–"}</td>
                        <td className="td"><RiskBar score={v.ml_risk_score} /></td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-panel2/60">
                          <td className="td" />
                          <td className="td" colSpan={6}>
                            <div className="grid gap-5 lg:grid-cols-2 py-1">
                              <div>
                                <div className="text-xs font-semibold text-muted mb-1">What it is</div>
                                <p className="text-sm text-ink/90 leading-relaxed max-w-[70ch]">{v.description || "No description."}</p>
                                {v.evidence && (
                                  <>
                                    <div className="text-xs font-semibold text-muted mt-3 mb-1">Evidence seen on the host</div>
                                    <div className="codebox">{v.evidence}</div>
                                  </>
                                )}
                                {v.confidence === "version-unconfirmed" && (
                                  <p className="text-sm text-medium mt-3">
                                    The version could not be confirmed. Check the installed version on the host before fixing.
                                  </p>
                                )}
                              </div>
                              {Array.isArray(v.ml_reasons) && v.ml_reasons.length > 0 && (
                                <div>
                                  <div className="text-xs font-semibold text-muted mb-2">
                                    Why the score is {Number(v.ml_risk_score ?? 0).toFixed(0)} (red raises it, green lowers it)
                                  </div>
                                  <Reasons reasons={v.ml_reasons} />
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
          {filtered.length > limit && (
            <div className="flex flex-wrap items-center justify-center gap-3 border-t border-edge px-5 py-4 text-sm text-muted">
              Showing {limit} of {filtered.length}
              <button className="btn btn-sm" onClick={() => setLimit(limit + 100)}>Show 100 more</button>
              <button className="btn btn-ghost btn-sm" onClick={() => setLimit(filtered.length)}>Show all</button>
            </div>
          )}
          {!filtered.length && (
            <Empty msg="No findings match" hint={rows.length ? "Clear the search or the filters to see more." : "Findings appear after the first scan."} />
          )}
        </Section>
      </div>
    </div>
  );
}
