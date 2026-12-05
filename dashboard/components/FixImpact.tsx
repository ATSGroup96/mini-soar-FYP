"use client";
// Fix Impact Preview: what a fix changes on the host and on the whole network,
// worked out by the patch-prioritization model before anything is executed.
// Used on the Patch Prioritization page and on the remediation approval card.
import { CheckCircle2, XCircle, TrendingDown } from "lucide-react";

function Row({ label, before, after, good = "down" }: {
  label: string; before: any; after: any; good?: "down" | "up";
}) {
  const changed = before !== after;
  const better = good === "down" ? Number(after) < Number(before) : Number(after) > Number(before);
  return (
    <tr>
      <td className="py-1.5 pr-3 text-sm text-muted">{label}</td>
      <td className="py-1.5 px-2 text-sm text-right tabular-nums">{String(before ?? "–")}</td>
      <td className="py-1.5 px-1 text-sm text-muted" aria-hidden>→</td>
      <td className={`py-1.5 pl-2 text-sm text-right tabular-nums ${changed ? (better ? "text-low font-semibold" : "text-critical font-semibold") : ""}`}>
        {String(after ?? "–")}
      </td>
    </tr>
  );
}

export default function FixImpact({ p, title = "Fix Impact Preview" }: { p: any; title?: string }) {
  if (!p) return null;
  const cb = p.counts_before || {};
  const ca = p.counts_after || {};
  const removed = p.drop > 0;
  return (
    <div className="rounded-card border border-edge overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 bg-panel2 border-b border-edge">
        <div>
          <div className="text-sm font-semibold">{title}</div>
          <div className="text-xs text-muted">
            Host <span className="ident text-xs">{p.ip}</span>. A prediction: nothing has been executed.
          </div>
        </div>
        <div className={`inline-flex items-center gap-1.5 rounded-ctl px-2.5 py-1 text-sm font-semibold ${removed ? "bg-low/10 text-low" : "bg-critical/10 text-critical"}`}
          title="How much the network's total component risk goes down">
          <TrendingDown size={15} />
          {removed ? `-${p.drop}` : p.drop === 0 ? "0" : `+${Math.abs(p.drop)}`} risk
        </div>
      </div>
      <div className="px-4 py-3">
        <table className="w-full">
          <thead className="sr-only"><tr><th>Measure</th><th>Before</th><th /><th>After</th></tr></thead>
          <tbody>
            <Row label="Host risk (CRS, grade)" before={`${p.host_crs_before} (${p.host_grade_before})`}
                 after={`${p.host_crs_after} (${p.host_grade_after})`} />
            <Row label="Network risk total" before={p.network_total_before} after={p.network_total_after} />
            <Row label="Network average host risk" before={p.network_avg_before} after={p.network_avg_after} />
            <Row label="Open ports" before={cb.open_ports} after={ca.open_ports} />
            <Row label="Open findings" before={cb.findings} after={ca.findings} />
            <Row label="Exploited (KEV) findings" before={cb.kev} after={ca.kev} />
            <Row label="Working default passwords" before={cb.default_creds} after={ca.default_creds} />
          </tbody>
        </table>
        {(p.closed_ports?.length > 0 || p.removed_findings?.length > 0 || p.cleared_default_creds?.length > 0) && (
          <div className="mt-2 pt-2 border-t border-edge text-sm text-ink/85">
            <span className="font-medium">Expected after the fix: </span>
            {p.closed_ports?.length > 0 && <>port {p.closed_ports.join(", ")} closed; </>}
            {p.removed_findings?.length > 0 && (
              <>{p.removed_findings.length} finding{p.removed_findings.length === 1 ? "" : "s"} gone
                ({p.removed_findings.slice(0, 4).join(", ")}{p.removed_findings.length > 4 ? ", …" : ""}); </>
            )}
            {p.cleared_default_creds?.length > 0 && <>default password off on :{p.cleared_default_creds.join(", :")}</>}
          </div>
        )}
        {p.note && <div className="mt-2 rounded-ctl bg-high/10 border border-high/30 px-3 py-2 text-sm">{p.note}</div>}
        {p.top_remaining?.length > 0 && (
          <div className="text-xs text-muted pt-2">
            Riskiest parts left: {p.top_remaining.map((c: any) => `${c.component} (${c.crs})`).join(", ")}
          </div>
        )}
      </div>
    </div>
  );
}

export function FixCheck({ c }: { c: any }) {
  if (!c) return null;
  return (
    <div className={`rounded-card border p-4 ${c.match ? "border-low/40 bg-low/[0.06]" : "border-critical/40 bg-critical/[0.06]"}`}>
      <div className="flex items-center gap-2 text-sm font-semibold">
        {c.match ? <CheckCircle2 size={16} className="text-low" /> : <XCircle size={16} className="text-critical" />}
        Checked by the next scan: {c.match ? <span className="text-low">as predicted</span> : <span className="text-critical">not as predicted</span>}
      </div>
      <div className="text-sm text-ink/85 mt-1">
        Predicted host risk {c.predicted_crs}, actual {c.actual_crs} (difference {c.error}).
      </div>
      {c.misses?.length > 0 && <div className="text-sm text-critical mt-1">{c.misses.join(", ")}</div>}
    </div>
  );
}
