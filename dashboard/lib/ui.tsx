"use client";
// Shared building blocks: badges, risk bar, stat tiles, sections, glossary
// tooltips and the plain-language labels used on every page.
import React from "react";
import { Info, Check } from "lucide-react";

// ---------------------------------------------------------------- tones / badges
export type Tone = "critical" | "high" | "medium" | "low" | "info" | "accent" | "neutral";

export const TONE: Record<Tone, string> = {
  critical: "bg-critical/10 text-critical border-critical/30",
  high: "bg-high/10 text-high border-high/30",
  medium: "bg-medium/10 text-medium border-medium/30",
  low: "bg-low/10 text-low border-low/30",
  info: "bg-info/10 text-info border-info/30",
  accent: "bg-accent/10 text-accent-ink border-accent/30",
  neutral: "bg-panel2 text-muted border-edge",
};

export function Badge({ tone = "neutral", children, title, className = "" }: {
  tone?: Tone; children: React.ReactNode; title?: string; className?: string;
}) {
  return <span className={`badge ${TONE[tone]} ${className}`} title={title}>{children}</span>;
}

const SEV_DOT: Record<string, string> = {
  critical: "bg-critical", high: "bg-high", medium: "bg-medium", low: "bg-low", info: "bg-info",
};

export function SeverityBadge({ level }: { level?: string }) {
  const l = (level || "info").toLowerCase();
  const tone = (["critical", "high", "medium", "low", "info"].includes(l) ? l : "info") as Tone;
  return (
    <span className={`badge ${TONE[tone]}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${SEV_DOT[tone]}`} aria-hidden />
      {l.charAt(0).toUpperCase() + l.slice(1)}
    </span>
  );
}

export function KevBadge({ on }: { on?: boolean }) {
  if (!on) return null;
  return (
    <span className={`badge ${TONE.critical}`} title="On CISA's Known Exploited Vulnerabilities list: attackers use it in the wild">
      KEV
    </span>
  );
}

// ---------------------------------------------------------------- grade + risk
const GRADE_COLOR: Record<string, string> = {
  A: "text-low border-low/50 bg-low/10",
  B: "text-low border-low/50 bg-low/10",
  C: "text-medium border-medium/50 bg-medium/10",
  D: "text-high border-high/50 bg-high/10",
  F: "text-critical border-critical/50 bg-critical/10",
};

export function GradeBadge({ grade, size = "md" }: { grade?: string | null; size?: "md" | "lg" }) {
  // no grade = not scored yet (new device, or results cleared): a dash, not "A"
  const g = grade ? grade.toUpperCase() : "–";
  const dim = size === "lg" ? "h-20 w-20 text-5xl rounded-xl" : "h-9 w-9 text-lg rounded-lg";
  return (
    <span
      className={`inline-flex shrink-0 items-center justify-center border-2 font-display font-bold ${dim} ${
        GRADE_COLOR[g] || "text-muted border-edge bg-panel2"
      }`}
      title={grade ? `Risk grade ${g} (A = low risk, F = critical)` : "Not scored yet: run a scan"}
    >
      {g}
    </span>
  );
}

export function riskTone(s: number): Tone {
  return s >= 80 ? "critical" : s >= 60 ? "high" : s >= 40 ? "medium" : "low";
}

export function RiskBar({ score }: { score?: number | null }) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const tone = riskTone(s);
  return (
    <div className="flex items-center gap-2" title={`Risk ${s.toFixed(0)} of 100`}>
      <div className="h-2 w-20 rounded-full bg-panel2 border border-edge overflow-hidden">
        <div className={`h-full ${SEV_DOT[tone]}`} style={{ width: `${s}%` }} />
      </div>
      <span className={`text-sm font-semibold tabular-nums w-7 text-right ${TEXT[tone]}`}>{s.toFixed(0)}</span>
    </div>
  );
}

const TEXT: Record<Tone, string> = {
  critical: "text-critical", high: "text-high", medium: "text-medium", low: "text-low",
  info: "text-info", accent: "text-accent-ink", neutral: "text-ink",
};

// ---------------------------------------------------------------- stat tile
export function StatCard({
  label, value, sub, tone = "default", term, icon,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  tone?: "default" | "critical" | "high" | "low";
  term?: keyof typeof GLOSSARY;
  icon?: React.ReactNode;
}) {
  const toneColor = tone === "default" ? "text-ink" : TEXT[tone];
  return (
    <div className="card p-4">
      <div className="flex items-center gap-2 text-[13px] font-medium text-muted">
        {icon}
        {term ? <Term k={term}>{label}</Term> : label}
      </div>
      <div className={`mt-1.5 font-display text-4xl font-semibold leading-none tabular-nums ${toneColor}`}>{value}</div>
      {sub && <div className="mt-2 text-xs text-muted">{sub}</div>}
    </div>
  );
}

// ---------------------------------------------------------------- empty state
export function Empty({ msg, hint, action }: { msg: string; hint?: string; action?: React.ReactNode }) {
  return (
    <div className="py-10 px-6 text-center">
      <div className="text-sm font-medium text-ink">{msg}</div>
      {hint && <div className="text-sm text-muted mt-1 max-w-md mx-auto">{hint}</div>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

// ---------------------------------------------------------------- section
export function Section({ title, sub, actions, children, flush = false, className = "", id }: {
  title?: React.ReactNode; sub?: React.ReactNode; actions?: React.ReactNode;
  children: React.ReactNode; flush?: boolean; className?: string; id?: string;
}) {
  return (
    <section id={id} className={`bg-panel border border-edge rounded-card ${flush ? "overflow-hidden" : "p-5"} ${className}`}>
      {(title || actions) && (
        <div className={`flex flex-wrap items-start justify-between gap-3 ${flush ? "px-5 pt-4 pb-3" : "mb-4"}`}>
          <div className="min-w-0 flex-1 basis-64">
            {title && <h2 className="card-title">{title}</h2>}
            {sub && <p className="card-sub">{sub}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

// ---------------------------------------------------------------- notes
export function Note({ tone = "info", title, children, icon }: {
  tone?: Tone; title?: React.ReactNode; children?: React.ReactNode; icon?: React.ReactNode;
}) {
  return (
    <div className={`flex gap-3 rounded-ctl border px-3.5 py-3 text-sm ${TONE[tone]}`}>
      <span className="mt-0.5 shrink-0">{icon || <Info size={16} />}</span>
      <div className="min-w-0 text-ink">
        {title && <div className={`font-semibold ${TEXT[tone]}`}>{title}</div>}
        {children && <div className={title ? "mt-0.5 text-muted" : "text-ink/90"}>{children}</div>}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- segmented control
export function Segmented<T extends string>({ value, onChange, options, label }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: React.ReactNode; count?: number }[];
  label?: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-ctl border border-edge bg-panel2 p-0.5">
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button
            key={o.value}
            role="radio"
            aria-checked={on}
            onClick={() => onChange(o.value)}
            className={`h-8 px-3 rounded-[6px] text-[13px] font-medium inline-flex items-center gap-1.5 transition-colors ${
              on ? "bg-panel text-ink shadow-sm border border-edge" : "text-muted hover:text-ink border border-transparent"
            }`}
          >
            {o.label}
            {o.count != null && (
              <span className={`text-xs tabular-nums ${on ? "text-muted" : "text-muted/80"}`}>{o.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------- stepper
export type StepState = "done" | "current" | "todo" | "failed" | "skipped";

export function Stepper({ steps }: { steps: { label: string; detail?: string; state: StepState }[] }) {
  return (
    <ol className="flex flex-wrap items-start gap-y-3">
      {steps.map((s, i) => {
        const dot =
          s.state === "done" ? "bg-low border-low text-on-accent"
          : s.state === "current" ? "bg-accent border-accent text-on-accent"
          : s.state === "failed" ? "bg-critical border-critical text-on-accent"
          : "bg-panel border-edge text-muted";
        return (
          <li key={s.label} className="flex items-start min-w-0">
            <div className="flex flex-col items-center text-center w-[92px]">
              <span className={`h-7 w-7 rounded-full border-2 flex items-center justify-center text-xs font-bold ${dot}`}>
                {s.state === "done" ? <Check size={14} strokeWidth={3} /> : s.state === "failed" ? "!" : i + 1}
              </span>
              <span className={`mt-1.5 text-xs font-semibold leading-tight ${s.state === "todo" || s.state === "skipped" ? "text-muted" : "text-ink"}`}>
                {s.label}
              </span>
              {s.detail && <span className="text-[11px] text-muted leading-tight mt-0.5">{s.detail}</span>}
            </div>
            {i < steps.length - 1 && (
              <span className={`mt-3.5 h-0.5 w-4 sm:w-6 shrink-0 ${s.state === "done" ? "bg-low" : "bg-edge"}`} aria-hidden />
            )}
          </li>
        );
      })}
    </ol>
  );
}

// ---------------------------------------------------------------- glossary
export const GLOSSARY = {
  cvss: "CVSS: how severe a flaw is on paper, 0 to 10 (from NVD).",
  epss: "EPSS: the chance this CVE is exploited in the next 30 days (FIRST.org).",
  kev: "CISA KEV: the US government's list of flaws attackers are actively using.",
  ml: "ML risk: our 0-100 score. A neural network combines CVSS, EPSS, KEV, default passwords, exposure and whether the version is confirmed.",
  crs: "CRS (component risk) = CCS × CVS. The fix ranking lowers this.",
  ccs: "CCS (criticality): how many other components depend on this one, weighted by the asset's importance.",
  cvs: "CVS (vulnerability score): how vulnerable this component is, from its findings' ML risk.",
  sla: "SLA: the deadline to fix a ticket, set by its severity (critical 24 h, high 72 h, medium 7 days).",
  unconfirmed: "Unconfirmed: the CVE applies to this product, but nmap could not prove the installed version is affected. Check the host before acting.",
  rogue: "Rogue: a device no admin has approved yet, or one whose hardware (MAC address) changed.",
  dryrun: "Dry-run: the fix is prepared and its commands are shown, but nothing is run on the host.",
  totp: "2FA code: the 6-digit code from your authenticator app. Each code works once.",
  playbook: "Playbook: a fix the engine can run for you (block a port, stop a service, lock an account), with an automatic undo.",
  grade: "Grade: A (low risk) to F (critical), from the host's risk score.",
} as const;

export function Term({ k, children }: { k: keyof typeof GLOSSARY; children: React.ReactNode }) {
  return (
    <span className="group relative inline-flex items-center gap-1 cursor-help" tabIndex={0}>
      <span className="underline decoration-dotted decoration-muted/70 underline-offset-[3px]">{children}</span>
      <span
        role="tooltip"
        className="pointer-events-none absolute left-0 top-full z-30 mt-2 w-64 rounded-ctl border border-edge bg-panel
                   px-3 py-2 text-xs font-normal normal-case leading-relaxed text-ink shadow-raise
                   opacity-0 translate-y-1 transition group-hover:opacity-100 group-hover:translate-y-0
                   group-focus:opacity-100 group-focus:translate-y-0 whitespace-normal text-left"
      >
        {GLOSSARY[k]}
      </span>
    </span>
  );
}

// ---------------------------------------------------------------- plain labels
export const ACTION_LABEL: Record<string, string> = {
  block_port: "Block port",
  stop_service: "Stop service",
  disable_account: "Lock account",
  patch_cve: "Vendor patch",
  custom: "Custom",
};

export function actionText(type?: string, params?: Record<string, any>) {
  const p = params || {};
  const what = ACTION_LABEL[type || ""] || (type || "").replace(/_/g, " ");
  const obj =
    type === "block_port" ? (p.port != null ? `${p.port}${p.proto ? "/" + p.proto : ""}` : "")
    : type === "stop_service" ? (p.service ?? p.port ?? "")
    : type === "disable_account" ? (p.username ?? (p.port != null ? `on :${p.port}` : ""))
    : type === "patch_cve" ? (p.cve_id ?? "")
    : "";
  return `${what}${obj !== "" ? " " + obj : ""}${p.os === "windows" ? " (Windows)" : ""}`;
}

export const REMEDIATION_STATUS: Record<string, { label: string; tone: Tone }> = {
  planned: { label: "Planned", tone: "neutral" },
  dry_run: { label: "Awaiting approval", tone: "high" },
  approved: { label: "Approved", tone: "accent" },
  executing: { label: "Running", tone: "info" },
  succeeded: { label: "Fixed", tone: "low" },
  failed: { label: "Failed", tone: "critical" },
  rolled_back: { label: "Rolled back", tone: "medium" },
  rejected: { label: "Rejected", tone: "neutral" },
};

export const TICKET_STATUS: Record<string, { label: string; tone: Tone }> = {
  open: { label: "Open", tone: "info" },
  in_progress: { label: "In progress", tone: "accent" },
  awaiting_approval: { label: "Awaiting approval", tone: "high" },
  approved: { label: "Approved", tone: "accent" },
  resolved: { label: "Resolved", tone: "low" },
  rejected: { label: "Rejected", tone: "neutral" },
  escalated: { label: "Escalated", tone: "critical" },
};

export function StatusBadge({ map, status }: {
  map: Record<string, { label: string; tone: Tone }>; status?: string;
}) {
  const s = map[status || ""] || { label: (status || "–").replace(/_/g, " "), tone: "neutral" as Tone };
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

export function fmtTime(iso?: string | null) {
  if (!iso) return "–";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso).slice(0, 16).replace("T", " ");
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export const ipOnly = (ip: any) => String(ip ?? "").split("/")[0];
