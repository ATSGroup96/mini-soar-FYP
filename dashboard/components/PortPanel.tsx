"use client";
// The dark panel of the Overview: a circle with one line per open port (longer =
// higher risk) and a patch panel with one socket per port. Both show the same
// ports: pointing at one lights up the other, choosing one shows its score.
import { rayColor } from "@/lib/risk";

export type PortInfo = {
  port: number;
  name: string;          // service name (ftp, ssh ...)
  software: string;      // product and version
  count: number;         // open findings on this port
  risk: number;          // highest risk on this port (0: nothing matched)
  kev: number;           // findings used in real attacks
  scored: boolean;       // false while the scan has not scored this port yet
};

const PLACES = 25;       // empty sockets shown before the first scan

export function Socket({ fill, line, pin, size = 38 }: { fill: string; line: string; pin: string; size?: number }) {
  return (
    <svg width={size} height={size * 0.87} viewBox="0 0 44 38" aria-hidden="true" style={{ flex: "none" }}>
      <path d="M3 3h38v24h-7v8H10v-8H3z" fill={fill} stroke={line} strokeWidth="2" />
      <path d="M12 4v7M17 4v7M22 4v7M27 4v7M32 4v7" stroke={pin} strokeWidth="2" />
    </svg>
  );
}

const pt = (a: number, r: number) => [360 + Math.sin(a) * r, 360 - Math.cos(a) * r];

export default function PortPanel({
  ports, active, onPick, onHover, core, coreNote, coreHot, sweeping, children,
}: {
  ports: PortInfo[];
  active: number;                       // index of the chosen / pointed port, -1 none
  onPick: (i: number) => void;
  onHover: (i: number) => void;
  core: string;                         // grade, or "54%" during a scan
  coreNote: string;
  coreHot: boolean;                     // red centre (finished scan)
  sweeping: boolean;                    // the scan beam turns
  children: React.ReactNode;            // headline and figures
}) {
  const n = ports.length;
  const labels = n > 0 && n <= 40;      // with many ports only the lines are drawn
  const rays = ports.map((p, i) => {
    const a = (i / n) * Math.PI * 2;
    const len = p.scored && p.risk ? Math.min(300, 88 + p.risk * 2.2) : 97;
    const [x1, y1] = pt(a, 90);
    const [x2, y2] = pt(a, len);
    return { x1, y1, x2, y2, color: p.scored && p.risk ? rayColor(p.risk) : "#8FA8B2", w: i === active ? 17 : 11 };
  });
  const [w1, w2, w3, w4] = [pt(-0.45, 264), pt(0, 264), pt(-0.45, 82), pt(0, 82)];

  return (
    <section aria-label="Risk of every open port" className="panel" style={{ padding: "24px 26px 20px" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "20px 36px" }}>
        <div style={{ flex: "1 1 430px", minWidth: 0, maxWidth: 580, margin: "0 auto" }}>
          <div style={{ position: "relative", width: "100%", aspectRatio: "1 / 1" }}>
            <svg viewBox="0 0 720 720" width="100%" height="100%" role="img"
              aria-label="Each line is an open port. A longer line means a higher risk."
              style={{ display: "block", position: "absolute", inset: 0 }}>
              <circle cx="360" cy="360" r="286" fill="var(--p-deep)" />
              {[264, 220, 176, 132].map((r) => <circle key={r} cx="360" cy="360" r={r} fill="none" stroke="var(--p-line)" />)}
              {sweeping && (
                <path className="sweep" d={`M${w3[0]} ${w3[1]}L${w1[0]} ${w1[1]}A264 264 0 0 1 ${w2[0]} ${w2[1]}L${w4[0]} ${w4[1]}Z`}
                  fill="#7FD0E6" opacity="0.32" />
              )}
              {rays.map((r, i) => (
                <line key={i} x1={r.x1} y1={r.y1} x2={r.x2} y2={r.y2} stroke={r.color} strokeWidth={r.w} strokeLinecap="round" />
              ))}
              <circle cx="360" cy="360" r="82" fill={coreHot ? "var(--r4)" : "#35515E"} />
            </svg>
            <div style={{ position: "absolute", left: "38%", top: "38%", width: "24%", height: "24%", display: "flex",
              flexDirection: "column", alignItems: "center", justifyContent: "center", textAlign: "center",
              color: coreHot ? "#17252B" : "var(--p-ink)" }}>
              <div style={{ font: "700 clamp(30px, 4.6vw, 62px)/0.95 var(--cond)" }}>{core}</div>
              <div style={{ fontWeight: 600, fontSize: 15 }}>{coreNote}</div>
            </div>
            {labels && ports.map((p, i) => {
              const [x, y] = pt((i / n) * Math.PI * 2, 320);
              const on = i === active;
              return (
                <button key={p.port} type="button" onClick={() => onPick(i)} onMouseEnter={() => onHover(i)}
                  onMouseLeave={() => onHover(-1)} onFocus={() => onHover(i)} onBlur={() => onHover(-1)}
                  aria-label={`Port ${p.port}, ${p.software}`}
                  style={{ position: "absolute", left: `${x / 7.2}%`, top: `${y / 7.2}%`, width: 50, height: 44,
                    margin: "-22px 0 0 -25px", padding: 0, border: 0, borderRadius: 5, cursor: "pointer",
                    background: on ? "var(--p-ink)" : "transparent", color: on ? "#17252B" : "var(--p-ink)",
                    font: "600 17px var(--cond)" }}>
                  {p.port}
                </button>
              );
            })}
          </div>
        </div>
        <div style={{ flex: "1.25 1 480px", minWidth: 0, display: "flex", flexDirection: "column", gap: 16 }}>
          {children}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(112px, 1fr))", gap: 8 }}>
            {n === 0 && Array.from({ length: PLACES }, (_, i) => (
              <div key={i} style={{ height: 74, borderRadius: 5, background: "var(--p-cell)", display: "flex", alignItems: "center",
                justifyContent: "flex-end", padding: "0 10px", opacity: 0.6 }}>
                <Socket fill="var(--p)" line="#35515E" pin="#35515E" />
              </div>
            ))}
            {ports.map((p, i) => {
              const on = i === active;
              const lit = p.scored && p.risk > 0;
              return (
                <button key={p.port} type="button" onClick={() => onPick(i)} onMouseEnter={() => onHover(i)}
                  onMouseLeave={() => onHover(-1)}
                  aria-label={`Port ${p.port}, ${p.software}, ${p.count} findings, highest risk ${p.risk || "none"}`}
                  aria-pressed={on}
                  style={{ height: 74, padding: "8px 10px", border: `2px solid ${on ? "#FFFFFF" : "transparent"}`, borderRadius: 5,
                    background: on ? "#36535F" : "var(--p-cell)", color: "var(--p-ink)", cursor: "pointer", display: "flex",
                    alignItems: "center", justifyContent: "space-between", textAlign: "left", gap: 6 }}>
                  <span style={{ minWidth: 0 }}>
                    <span style={{ display: "block", font: "600 21px/1.1 var(--cond)" }}>{p.port}</span>
                    <span style={{ display: "block", font: "500 14px/1.3 var(--sans)", color: "var(--p-mut)", overflow: "hidden",
                      textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{p.name}</span>
                  </span>
                  <Socket fill={lit ? rayColor(p.risk) : "#0E212A"} line={lit ? rayColor(p.risk) : "#8FA8B2"}
                    pin={lit ? "#17252B" : "#8FA8B2"} />
                </button>
              );
            })}
          </div>
        </div>
      </div>
      <div className="legend pm" style={{ marginTop: 14 }}>
        <span>Line length and socket colour show the highest risk on each port:</span>
        <span><i className="sw" style={{ background: "var(--r4)" }} />80 to 100</span>
        <span><i className="sw" style={{ background: "var(--r3)" }} />60 to 79</span>
        <span><i className="sw" style={{ background: "var(--r2)" }} />40 to 59</span>
        <span><i className="sw" style={{ background: "var(--r1)" }} />below 40</span>
        <span><i className="sw" style={{ border: "2px solid #8FA8B2", boxSizing: "border-box" }} />open, nothing matched</span>
      </div>
    </section>
  );
}
