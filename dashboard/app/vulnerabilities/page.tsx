"use client";
// Vulnerabilities: every finding, highest risk first, with search and filters.
// Choosing one shows what it is, the proof from the machine and its score. The
// watchlist below makes an alert when a scan finds a chosen CVE.
import { useEffect, useMemo, useState } from "react";
import Breakdown from "@/components/Breakdown";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { getSupabase } from "@/lib/supabaseClient";
import {
  type Asset, type Service, type Vuln, TOOL_NAME, badgeColor, findingName, gradeOf, ipOnly, isOpen, num,
} from "@/lib/risk";

const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const PAGE = 100;

function Watchlist({ found }: { found: Set<string> }) {
  const watch = useTable<{ id: string; cve_id: string; note: string | null }>("cve_watchlist", { orderBy: "created_at" });
  const [cve, setCve] = useState("");
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState("");
  const id = cve.trim().toUpperCase();

  const explain = (e: { code?: string; message: string }) =>
    e.code === "23505" ? `${id} is already on the watchlist.` :
    /row-level security/i.test(e.message) ? "Only an analyst or an admin can change the watchlist." : e.message;

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!CVE_ID.test(id)) { setMsg("Write it like this: CVE-2017-7494"); return; }
    const sb = getSupabase();
    if (!sb) return;
    const { error } = await sb.from("cve_watchlist").insert({ cve_id: id, note: note.trim() || null });
    if (error) { setMsg(explain(error)); return; }
    setMsg(`${id} added. You get an alert when a scan finds it.`);
    setCve(""); setNote("");
    watch.reload();
  }
  async function remove(rowId: string, cveId: string) {
    const { error } = (await getSupabase()?.from("cve_watchlist").delete().eq("id", rowId)) || {};
    setMsg(error ? explain(error) : `${cveId} removed.`);
    watch.reload();
  }

  return (
    <section aria-label="Watchlist" style={{ marginTop: 30, paddingTop: 20, borderTop: "2px solid var(--st)", display: "flex", flexWrap: "wrap", gap: "18px 48px" }}>
      <div style={{ flex: "1 1 380px" }}>
        <h2 className="h2">Watchlist</h2>
        <p style={{ margin: "6px 0 0", maxWidth: "52ch" }}>
          Add a CVE you are worried about. When a scan finds it, you get an alert on the Alerts page, even if its risk is low.
        </p>
      </div>
      <div style={{ flex: "1.6 1 560px", minWidth: 0 }}>
        <form onSubmit={add} style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "end" }}>
          <div style={{ flex: "0 1 200px" }}><label className="lab" htmlFor="w">CVE number</label>
            <input id="w" className="field" value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2011-2523" /></div>
          <div style={{ flex: "1 1 220px" }}><label className="lab" htmlFor="wn">Why it matters (optional)</label>
            <input id="wn" className="field" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} /></div>
          <button type="submit" className="btn2">Add</button>
        </form>
        <p role="status" style={{ margin: "6px 0", minHeight: 23 }}>{msg || watch.error || ""}</p>
        <ul style={{ margin: 0, padding: 0, listStyle: "none" }}>
          {watch.rows.map((w) => (
            <li key={w.id} style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "4px 16px", borderTop: "1px solid var(--ln)" }}>
              <b style={{ fontWeight: 600 }}>{w.cve_id}</b>
              <span style={{ flex: "1 1 160px" }}>{w.note || ""}</span>
              <span>{found.has(w.cve_id) ? "Found in the last scan" : "Not seen yet"}</span>
              <button type="button" className="lbtn" aria-label={`Remove ${w.cve_id}`} onClick={() => remove(w.id, w.cve_id)}>Remove</button>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

export default function VulnerabilitiesPage() {
  const vulns = useTable<Vuln>("vulnerabilities", { orderBy: "ml_risk_score", limit: 50000 });
  const assets = useTable<Asset>("assets");
  const services = useTable<Service>("services", { limit: 20000 });
  const [q, setQ] = useState("");
  const [tool, setTool] = useState("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [withFixed, setWithFixed] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const [chosen, setChosen] = useState<string | null>(null);
  const [pdf, setPdf] = useState("");

  useEffect(() => {
    const s = new URLSearchParams(window.location.search).get("q");
    if (s) setQ(s);
  }, []);

  const ipOf = useMemo(() => Object.fromEntries(assets.rows.map((a) => [a.id, ipOnly(a.ip)])), [assets.rows]);
  const svcOf = useMemo(() => Object.fromEntries(services.rows.map((s) => [s.id, s])), [services.rows]);
  const manyMachines = assets.rows.length > 1;
  const open = vulns.rows.filter(isOpen);
  const fixedCount = vulns.rows.length - open.length;
  const counts = (src: string) => open.filter((v) => (v.source || "cve") === src).length;

  const list = vulns.rows.filter((v) => {
    if (!withFixed && !isOpen(v)) return false;
    if (tool !== "all" && (v.source || "cve") !== tool) return false;
    if (kevOnly && !v.in_kev) return false;
    if (!q) return true;
    const s = svcOf[v.service_id || ""];
    const hay = [findingName(v), v.title, v.impact, v.description, s?.port, s?.product, s?.service_name, ipOf[v.asset_id]]
      .join(" ").toLowerCase();
    return hay.includes(q.trim().toLowerCase());
  });
  const shown = list.slice(0, limit);
  const sel = list.find((v) => v.id === chosen) || list[0];
  const selSvc = sel ? svcOf[sel.service_id || ""] : undefined;
  const watchedFound = new Set(open.map((v) => v.cve_id || ""));

  async function downloadPdf() {
    setPdf("Making the report");
    try { await api.downloadReport(); setPdf(""); }
    catch (e: any) { setPdf(`The report could not be made: ${e.message}`); }
  }

  const where = (v: Vuln) => {
    const s = svcOf[v.service_id || ""];
    return { port: s?.port, soft: s ? [s.product, s.version].filter(Boolean).join(" ") || s.service_name || "" : "" };
  };

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "10px 24px", alignItems: "end", justifyContent: "space-between" }}>
        <div>
          <h1 className="h1">{open.length} finding{open.length === 1 ? "" : "s"}, highest risk first</h1>
          <p className="lede">Choose a finding to see what it is, the proof, and how its score was calculated.</p>
        </div>
        <div style={{ marginBottom: 18 }}>
          <button type="button" className="btn2" onClick={downloadPdf}>Download report (PDF)</button>
          {pdf && <p role="status" className="mut" style={{ margin: "6px 0 0" }}>{pdf}</p>}
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "10px 14px", alignItems: "end", marginBottom: 14 }}>
        <div style={{ flex: "0 1 230px" }}><label className="lab" htmlFor="q">Search</label>
          <input id="q" className="field" value={q} placeholder="CVE, port or word"
            onChange={(e) => { setQ(e.target.value); setLimit(PAGE); }} /></div>
        <div role="group" aria-label="Which tool found it" style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {[["all", `All tools, ${open.length}`], ["cve", `CVE match, ${counts("cve")}`], ["nuclei", `Nuclei, ${counts("nuclei")}`],
            ["netexec", `NetExec, ${counts("netexec")}`]].map(([k, label]) => (
            <button key={k} type="button" className="btn2" aria-pressed={tool === k} onClick={() => { setTool(k); setLimit(PAGE); }}>{label}</button>
          ))}
        </div>
        <label className="check"><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />Only used in real attacks</label>
        <label className="check"><input type="checkbox" checked={withFixed} onChange={(e) => setWithFixed(e.target.checked)} />Include fixed ({fixedCount})</label>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "28px 36px", alignItems: "flex-start" }}>
        <section aria-label="Findings" style={{ flex: "2.1 1 700px", minWidth: 0 }}>
          <div className="scroll">
            <table className="tbl" style={{ minWidth: 760 }}>
              <thead><tr>
                <th scope="col" style={{ width: "36%" }}>Finding</th><th scope="col" style={{ width: "19%" }}>Where</th>
                <th scope="col" style={{ width: "10%" }}>Severity</th><th scope="col" className="r" style={{ width: "7%" }}>CVSS</th>
                <th scope="col" className="r" style={{ width: "8%" }}>EPSS</th><th scope="col" style={{ width: "12%" }}>Found by</th>
                <th scope="col" className="r" style={{ width: "8%" }}>Risk</th>
              </tr></thead>
              <tbody>
                {shown.map((v) => {
                  const w = where(v);
                  const tags = [v.in_kev && "Used in real attacks", v.confidence === "version-unconfirmed" && "Unconfirmed",
                    !isOpen(v) && "Fixed"].filter(Boolean).join(", ");
                  return (
                    <tr key={v.id} className={sel?.id === v.id ? "on" : ""}>
                      <th scope="row">
                        <button type="button" className="rowbtn" onClick={() => setChosen(v.id)} aria-pressed={sel?.id === v.id}>
                          <b style={{ fontWeight: 600 }}>{findingName(v)}</b><br />
                          {v.impact || (v.cve_id ? v.title !== v.cve_id && v.title : "") || ""}
                          {tags && <><br /><span className={`tag${v.in_kev ? " kev" : ""}`}>{tags}</span></>}
                        </button>
                      </th>
                      <td>{manyMachines && <>{ipOf[v.asset_id]}<br /></>}{w.port != null ? `Port ${w.port}` : ""}<br />{w.soft}</td>
                      <td style={{ textTransform: "capitalize" }}>{v.severity || "info"}</td>
                      <td className="r num">{v.cvss_score != null ? num(v.cvss_score).toFixed(1) : ""}</td>
                      <td className="r num">{v.epss_score ? `${(num(v.epss_score) * 100).toFixed(1)}%` : "none"}</td>
                      <td>{TOOL_NAME[v.source || "cve"] || v.source}</td>
                      <td className="r"><span className="risk num" style={{ background: badgeColor(v.ml_risk_score) }}>{num(v.ml_risk_score).toFixed(1)}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "10px 20px", marginTop: 14 }}>
            <span>{list.length ? `Showing ${shown.length} of ${list.length}.` : vulns.loading ? "Loading" :
              vulns.rows.length ? "Nothing matches. Clear the search or choose another tool." : "Findings appear here after the first scan."}</span>
            {list.length > limit && <button type="button" className="btn2" onClick={() => setLimit(limit + PAGE)}>Show 100 more</button>}
            {list.length > limit && <button type="button" className="lbtn" onClick={() => setLimit(list.length)}>Show all</button>}
          </div>
        </section>

        {sel && (
          <div style={{ flex: "1 1 360px", minWidth: 0, position: "sticky", top: 12 }}>
            <aside aria-label="The chosen finding" className="panel" style={{ padding: "22px 24px 24px" }}>
              <h2 className="h2">{findingName(sel)}</h2>
              <p className="pm" style={{ margin: "4px 0 14px" }}>
                {sel.impact ? `${sel.impact}. ` : ""}{ipOf[sel.asset_id]}{selSvc ? `, port ${selSvc.port}` : ""}.
              </p>
              <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
                <div className="num" style={{ font: "600 58px/1 var(--cond)", color: badgeColor(sel.ml_risk_score) }}>{num(sel.ml_risk_score).toFixed(1)}</div>
                <div className="pm">out of 100,<br />grade {gradeOf(num(sel.ml_risk_score))}</div>
              </div>
              <div style={{ marginTop: 14 }}><Breakdown reasons={sel.ml_reasons} score={num(sel.ml_risk_score)} dark /></div>
              <h3 className="h3" style={{ marginTop: 18 }}>What it is</h3>
              <p style={{ margin: "4px 0 0" }}>{sel.description || "No description was saved."}</p>
              {sel.confidence === "version-unconfirmed" && (
                <p style={{ margin: "8px 0 0" }}>The exact version could not be confirmed. Check the machine before fixing.</p>
              )}
              <h3 className="h3" style={{ marginTop: 16 }}>Proof from the machine</h3>
              <code className="code" style={{ marginTop: 4, background: "#0E212A", color: "var(--p-ink)", fontSize: 14 }}>
                {sel.evidence || "No proof was saved. Run a new scan to see it."}
              </code>
            </aside>
          </div>
        )}
      </div>

      <Watchlist found={watchedFound} />
    </>
  );
}
