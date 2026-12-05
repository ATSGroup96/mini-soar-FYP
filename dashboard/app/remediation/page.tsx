"use client";
import { useState } from "react";
import Link from "next/link";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import FixImpact, { FixCheck } from "@/components/FixImpact";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import {
  Empty, Section, Stepper, StatusBadge, REMEDIATION_STATUS, actionText, fmtTime, Note, Term, Segmented,
  type StepState,
} from "@/lib/ui";
import { ShieldCheck, ShieldX, RotateCcw, CheckCircle2, XCircle, Lock } from "lucide-react";

// where a remediation is in the safety pipeline
function steps(status?: string, verified?: boolean | null): { label: string; detail?: string; state: StepState }[] {
  const at =
    status === "dry_run" || status === "planned" ? 0
    : status === "approved" ? 1
    : status === "executing" ? 2
    : status === "succeeded" ? 4
    : status === "rolled_back" ? 4
    : status === "failed" ? 2
    : status === "rejected" ? 1
    : 0;
  const base = [
    { label: "Dry-run", detail: "commands prepared" },
    { label: "Approved", detail: "admin + 2FA" },
    { label: "Executed", detail: "on the host" },
    { label: "Verified", detail: "re-checked" },
  ];
  return base.map((b, i) => {
    let state: StepState = i < at ? "done" : i === at ? "current" : "todo";
    if (status === "rejected" && i === 1) state = "failed";
    if (status === "failed" && i === 2) state = "failed";
    if (status === "rolled_back" && i === 3) state = "failed";
    if (status === "succeeded" && i === 3 && verified === false) state = "failed";
    const detail = status === "rolled_back" && i === 3 ? "undone" : b.detail;
    return { ...b, detail, state };
  });
}

type View = "pending" | "all";

export default function RemediationPage() {
  const { rows } = useTable<any>("remediations", { orderBy: "created_at" });
  const [activeId, setActiveId] = useState<string | null>(null);
  const active = rows.find((r) => r.id === activeId) || null;   // stays live (realtime)
  const [totp, setTotp] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<View>("all");

  async function run(fn: () => Promise<any>, ok: string) {
    if (!active) return;
    setBusy(true);
    setMsg("");
    try {
      await fn();
      setMsg(ok);
      setTotp("");
    } catch (e: any) {
      setMsg(`Refused: ${e.message}`);
    } finally {
      setBusy(false);
    }
  }
  const approve = () => run(() => api.approveRemediation(active.id, totp),
    "Approved + armed. The worker executes it, checks the host, and the next scan checks the preview.");
  const rollback = () => run(() => api.rollbackRemediation(active.id, totp),
    "Rolled back. The host is back to its previous state.");
  const reject = () => run(() => api.rejectRemediation(active.id, "rejected from dashboard"), "Rejected.");

  const pending = rows.filter((r) => r.status === "dry_run");
  const shown = view === "pending" ? pending : rows;
  const okMsg = msg && !msg.startsWith("Refused");

  const otpInput = (
    <div>
      <label className="label" htmlFor="totp"><Term k="totp">2FA code</Term></label>
      <input
        id="totp"
        className="input otp w-full h-11"
        placeholder="000000" value={totp} maxLength={6} inputMode="numeric" autoComplete="one-time-code"
        onChange={(e) => setTotp(e.target.value)}
      />
      <div className="hint">From your authenticator app. Not set up yet? <Link href="/settings" className="link">Settings</Link>.</div>
    </div>
  );

  return (
    <div>
      <Topbar title="Remediation" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        <Section title={<span className="inline-flex items-center gap-2"><Lock size={16} className="text-accent-ink" /> Every fix passes the same safety gate</span>}>
          <ol className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4 text-sm">
            {[
              ["Allowlist + dry-run", "Only hosts in the authorized scope. The exact commands and the Fix Impact Preview are shown first."],
              ["Admin approval + 2FA", "An admin approves with a fresh 6-digit code. Each code works once."],
              ["Run, then verify", "The engine runs the fix and checks the host. If the check fails, it undoes the change by itself."],
              ["Next scan confirms", "The next scan compares the real result with the preview. Any fix can be rolled back with 2FA."],
            ].map(([t, d], i) => (
              <li key={t} className="flex gap-3">
                <span className="h-7 w-7 shrink-0 rounded-full bg-accent/10 text-accent-ink border border-accent/30 text-xs font-bold flex items-center justify-center">{i + 1}</span>
                <div><div className="font-semibold">{t}</div><div className="text-muted mt-0.5 leading-relaxed">{d}</div></div>
              </li>
            ))}
          </ol>
        </Section>

        {rows.some((r) => r.status === "failed" && /FORCE_DRY_RUN/.test(r.result_output || "")) && (
          <Note tone="medium" title="Some fixes did not run">
            The kill switch (FORCE_DRY_RUN) was on in .env. Switch it off on the engine and plan those fixes again.
          </Note>
        )}
        <div className="grid xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] gap-5 items-start">
          <Section flush title="Fixes" sub="Newest first. Select one to review it."
            actions={
              <Segmented<View> label="Show" value={view} onChange={setView} options={[
                { value: "pending", label: "Waiting for approval", count: pending.length },
                { value: "all", label: "All", count: rows.length },
              ]} />
            }>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th className="th">Fix</th>
                    <th className="th">Status</th>
                    <th className="th">Verified</th>
                    <th className="th"><span className="sr-only">Open</span></th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.id} className={`row-hover cursor-pointer ${r.id === activeId ? "row-active" : ""}`}
                      onClick={() => { setActiveId(r.id); setMsg(""); }}>
                      <td className="td">
                        <div className="font-medium">{actionText(r.action_type, r.action_params)}</div>
                        <div className="text-xs text-muted mt-0.5">
                          <span className="ident text-xs mr-2">{r.action_params?.target_ip || "–"}</span>{fmtTime(r.executed_at || r.created_at)}
                        </div>
                      </td>
                      <td className="td"><StatusBadge map={REMEDIATION_STATUS} status={r.status} /></td>
                      <td className="td">
                        {r.verified_fixed === true ? (
                          <span className="inline-flex items-center gap-1 text-low text-sm font-medium"><CheckCircle2 size={15} /> Yes</span>
                        ) : r.verified_fixed === false ? (
                          <span className="inline-flex items-center gap-1 text-high text-sm font-medium"><XCircle size={15} /> No</span>
                        ) : <span className="text-muted">–</span>}
                      </td>
                      <td className="td text-right">
                        <button className={`btn btn-sm ${r.status === "dry_run" ? "btn-primary" : ""}`}
                          onClick={(e) => { e.stopPropagation(); setActiveId(r.id); setMsg(""); }}>
                          {r.status === "dry_run" ? "Review" : "Details"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!shown.length && (
              <Empty msg={view === "pending" ? "Nothing is waiting for approval" : "No fixes yet"}
                hint="Open Tickets and press Plan fix to prepare one."
                action={<Link href="/tickets" className="btn btn-sm">Go to Tickets</Link>} />
            )}
          </Section>

          <div className="xl:sticky xl:top-[88px]">
            <Section>
              {active ? (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="text-xs text-muted">{active.status === "dry_run" ? "Review and approve" : "Result"}</div>
                      <h2 className="font-display text-2xl font-semibold leading-tight">{actionText(active.action_type, active.action_params)}</h2>
                      <div className="ident text-xs text-muted mt-0.5">{active.action_params?.target_ip}</div>
                    </div>
                    <StatusBadge map={REMEDIATION_STATUS} status={active.status} />
                  </div>
                  <Stepper steps={steps(active.status, active.verified_fixed)} />

                  {active.status !== "dry_run" ? (
                    <>
                      <div>
                        <div className="text-xs font-semibold text-muted mb-1">Output from the host</div>
                        <pre className="codebox max-h-64">{active.result_output || active.command_preview}</pre>
                      </div>
                      <FixImpact p={active.fix_prediction} title="Fix Impact Preview (as approved)" />
                      <FixCheck c={active.fix_check} />
                      {active.status === "succeeded" && (
                        <div className="rounded-card border border-edge p-4 space-y-3">
                          <div className="text-sm font-semibold">Undo this change</div>
                          {otpInput}
                          <button className="btn btn-danger w-full" onClick={rollback} disabled={busy || totp.length < 6}>
                            <RotateCcw size={15} /> Roll back this change
                          </button>
                        </div>
                      )}
                    </>
                  ) : (
                    <>
                      <div>
                        <div className="text-xs font-semibold text-muted mb-1">Commands that will run (and the undo)</div>
                        <pre className="codebox max-h-56">{active.dry_run_output || active.command_preview}</pre>
                      </div>
                      {active.fix_prediction ? (
                        <FixImpact p={active.fix_prediction} />
                      ) : (
                        <Note tone="neutral">No Fix Impact Preview for this fix (run migration 006, or a manual action).</Note>
                      )}
                      <div className="rounded-card border border-accent/30 bg-accent/[0.04] p-4 space-y-3">
                        {otpInput}
                        <div className="flex gap-2">
                          <button className="btn btn-primary flex-1" onClick={approve} disabled={busy || totp.length < 6}>
                            <ShieldCheck size={15} /> Approve and run
                          </button>
                          <button className="btn" onClick={reject} disabled={busy}>
                            <ShieldX size={15} /> Reject
                          </button>
                        </div>
                        {active.rollback_plan?.cmds && (
                          <div className="text-xs text-muted flex items-center gap-1.5">
                            <RotateCcw size={12} /> The undo is stored and can be run after execution.
                          </div>
                        )}
                      </div>
                    </>
                  )}
                  {msg && (
                    <div className={`text-sm font-medium ${okMsg ? "text-low" : "text-critical"}`} role="status">{msg}</div>
                  )}
                </div>
              ) : (
                <Empty msg="Select a fix to review it"
                  hint={pending.length ? `${pending.length} ${pending.length === 1 ? "fix is" : "fixes are"} waiting for approval.` : "Approve, reject or roll back from here."}
                  action={pending.length ? (
                    <button className="btn btn-primary btn-sm" onClick={() => { setActiveId(pending[0].id); setMsg(""); }}>
                      Review the first one
                    </button>
                  ) : undefined} />
              )}
            </Section>
          </div>
        </div>
      </div>
    </div>
  );
}
