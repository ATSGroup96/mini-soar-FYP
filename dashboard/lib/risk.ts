// Risk colours, grades and the score breakdown, shared by every page.

export type Vuln = {
  id: string; asset_id: string; service_id: string | null;
  cve_id: string | null; title: string | null; finding_key: string | null; source: string | null;
  severity: string | null; cvss_score: number | null; epss_score: number | null;
  in_kev: boolean | null; ml_risk_score: number | null; ml_reasons: string[] | null;
  confidence: string | null; status: string | null; description: string | null;
  evidence: string | null; impact?: string | null; detected_at?: string | null;
};
export type Service = {
  id: string; asset_id: string; scan_id: string | null; port: number; protocol: string | null;
  state: string | null; service_name: string | null; product: string | null; version: string | null;
  has_default_cred: boolean | null;
};
export type Asset = {
  id: string; ip: string; mac: string | null; hostname: string | null; os_guess: string | null;
  last_seen: string | null; first_seen: string | null; is_rogue: boolean | null;
  is_authorized: boolean | null; risk_score: number | null; risk_grade: string | null;
};
export type Scan = {
  id: string; started_at: string | null; finished_at: string | null; status: string | null;
  scope: string | null; host_count: number | null;
  summary: { duration_sec?: number; error?: string } | null;
};

export const num = (x: unknown) => (x == null || x === "" ? 0 : Number(x));

/** "192.168.56.101/32" -> "192.168.56.101" */
export const ipOnly = (ip: string | null | undefined) => String(ip || "").split("/")[0];

export function gradeOf(score: number): string {
  return score >= 80 ? "F" : score >= 60 ? "D" : score >= 40 ? "C" : score >= 20 ? "B" : "A";
}

export const GRADE_HEADLINE: Record<string, string> = {
  F: "at critical risk", D: "at high risk", C: "at medium risk", B: "at low risk", A: "at very low risk",
};

/** colour of a line / socket on the dark panel */
export function rayColor(risk: number | null | undefined): string {
  const r = num(risk);
  return r >= 80 ? "var(--r4)" : r >= 60 ? "var(--r3)" : r >= 40 ? "var(--r2)" : r > 0 ? "var(--r1)" : "none";
}
/** colour of a risk badge on the light page */
export function badgeColor(risk: number | null | undefined): string {
  const r = num(risk);
  return r >= 80 ? "var(--b4)" : r >= 60 ? "var(--b3)" : r >= 40 ? "var(--b2)" : "var(--b1)";
}
export const LEVEL_COLOR: Record<string, string> = {
  critical: "var(--r4)", high: "var(--r3)", medium: "var(--r2)", low: "var(--r1)", info: "#7FD0E6",
};

export const SEVERITIES = [
  { key: "critical", name: "critical", color: "#D93A1C" },
  { key: "high", name: "high", color: "#E99A1F" },
  { key: "medium", name: "medium", color: "#F0DC8A" },
  { key: "low", name: "low", color: "#6FA5B8" },
  { key: "info", name: "info", color: "#8FA8B2" },
];

export const TOOL_NAME: Record<string, string> = { cve: "CVE match", nuclei: "Nuclei", netexec: "NetExec" };

/** name of a finding: CVE id, else the tool's title */
export const findingName = (v: Vuln) => v.cve_id || v.title || v.finding_key || "Finding";

export const isOpen = (v: Vuln) => (v.status || "open") === "open";

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "never";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "unknown";
  return d.toLocaleString("en-GB", { day: "numeric", month: "long", year: "numeric", hour: "numeric",
    minute: "2-digit", hour12: true });
}

export function fmtDuration(sec: number | null | undefined): string {
  const s = num(sec);
  if (!s) return "";
  if (s < 90) return `${Math.round(s)} seconds`;
  return `${Math.round(s / 60)} minutes`;
}

// ---- score breakdown -------------------------------------------------------------
export type Part = { text: string; value: number; color: string };
export type Breakdown = { parts: Part[]; adjust: Part[]; total: number; watched: boolean };

const PART_COLORS: [RegExp, string][] = [
  [/severe|cvss/i, "#E9F0F2"],
  [/chance of|exploit|epss/i, "#4DB8DC"],
  [/real attacks|kev/i, "#FF5A3C"],
  [/default (login|credential)/i, "#FFB02E"],
  [/important|sensitivity/i, "#8FA8B2"],
  [/open ports|exposure/i, "#6E8893"],
  [/unknown device|rogue|unauthorized/i, "#C3A6D6"],
  [/outside the lab|internet/i, "#9DB8D9"],
];

/** "How severe it is (CVSS) (+39.2)" -> { text, value } */
export function parseReason(r: string): { text: string; value: number | null } {
  const m = r.match(/^(.*)\(([+-]?\d+(?:\.\d+)?)\)\s*$/);
  return m ? { text: m[1].trim(), value: Number(m[2]) } : { text: r, value: null };
}

/** The stored reasons -> parts that add points, lines that take points off, total. */
export function breakdown(reasons: string[] | null | undefined): Breakdown {
  const parts: Part[] = [];
  const adjust: Part[] = [];
  let watched = false;
  let total = 0;
  for (const r of reasons || []) {
    const p = parseReason(r);
    if (p.value == null) { if (/watchlist/i.test(p.text)) watched = true; continue; }
    total += p.value;
    if (p.value >= 0 && !/raised to|limited|not confirmed|maximum/i.test(p.text)) {
      const color = PART_COLORS.find(([re]) => re.test(p.text))?.[1] || "#8FA8B2";
      parts.push({ text: p.text, value: p.value, color });
    } else {
      adjust.push({ text: p.text, value: p.value, color: p.value >= 0 ? "#FF5A3C" : "#41606E" });
    }
  }
  return { parts, adjust, total: Math.round(total * 10) / 10, watched };
}
