"use client";
// How a risk score was made: a bar of the parts, every part with its points, the
// lines that take points off (unconfirmed version, KEV band), and the total.
import { breakdown } from "@/lib/risk";

export default function Breakdown({ reasons, score, dark = false }: {
  reasons: string[] | null | undefined; score: number; dark?: boolean;
}) {
  const b = breakdown(reasons);
  const positive = b.parts.reduce((s, p) => s + p.value, 0);
  const rest = Math.max(1, 115 - positive);
  const darkInk = dark ? undefined : (c: string) => (c === "#E9F0F2" ? "var(--st)" : c);
  const color = (c: string) => (darkInk ? darkInk(c) : c);
  if (!b.parts.length && !b.adjust.length) {
    return <p style={{ margin: 0 }}>No breakdown was saved for this finding. Run a new scan to see it.</p>;
  }
  return (
    <div>
      <div aria-hidden="true" style={{ display: "flex", gap: 2, height: 28, margin: "0 0 10px" }}>
        {b.parts.map((p) => <div key={p.text} style={{ flex: `${p.value} 1 0`, background: color(p.color) }} />)}
        <div style={{ flex: `${rest} 1 0`, background: dark ? "#2C4754" : "var(--in)" }} />
      </div>
      <ul style={{ margin: 0, padding: 0, listStyle: "none" }}>
        {b.parts.map((p) => (
          <li key={p.text} style={{ display: "flex", alignItems: "baseline", gap: 10, padding: "3px 0" }}>
            <i className="sw" style={{ background: color(p.color), width: 12, height: 12 }} />
            <span style={{ flex: "1 1 auto" }}>{p.text}</span>
            <b className="num" style={{ fontWeight: 600 }}>+{p.value.toFixed(1)}</b>
          </li>
        ))}
        {b.adjust.map((p) => (
          <li key={p.text} style={{ display: "flex", alignItems: "baseline", gap: 10, padding: "3px 0" }}>
            <i className="sw" style={{ width: 12, height: 12, border: "2px solid currentColor", boxSizing: "border-box" }} />
            <span style={{ flex: "1 1 auto" }}>{p.text}</span>
            <b className="num" style={{ fontWeight: 600 }}>{p.value > 0 ? "+" : ""}{p.value.toFixed(1)}</b>
          </li>
        ))}
        <li style={{ display: "flex", alignItems: "baseline", gap: 10, padding: "6px 0 0", marginTop: 4,
          borderTop: `1px solid ${dark ? "#41606E" : "var(--ln)"}` }}>
          <span style={{ flex: "1 1 auto", fontWeight: 600 }}>Total, the risk score</span>
          <b className="num" style={{ fontWeight: 600 }}>{score.toFixed(1)}</b>
        </li>
      </ul>
      {b.watched && <p style={{ margin: "10px 0 0" }}>This CVE is on your watchlist, so its scan made an alert.</p>}
    </div>
  );
}
