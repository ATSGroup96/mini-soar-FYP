"use client";
import { useState } from "react";
import Topbar from "@/components/Topbar";
import { api } from "@/lib/api";
import { Section } from "@/lib/ui";
import { FileDown, Check } from "lucide-react";

const CONTENTS = [
  "Executive summary: security grade, devices, findings, KEV count",
  "Device inventory with each device's grade",
  "Prioritized findings with host, ports and whether the version is confirmed",
  "Default passwords and TLS certificate problems",
  "Patch prioritization: top fixes, our model vs the paper's baseline, prediction accuracy",
  "Remediation history",
  "MITRE ATT&CK techniques the findings map to",
];

export default function ReportsPage() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function download() {
    setBusy(true);
    setErr("");
    try {
      await api.downloadReport();
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <Topbar title="Reports" />
      <div className="p-4 sm:p-6 space-y-5">
        <Section className="max-w-3xl" title="Security assessment report (PDF)"
          sub="Built from the latest scan when you press the button. It takes a few seconds.">
          <ul className="space-y-2">
            {CONTENTS.map((c) => (
              <li key={c} className="flex gap-2.5 text-sm">
                <Check size={16} className="text-low mt-0.5 shrink-0" />
                <span className="text-ink/90">{c}</span>
              </li>
            ))}
          </ul>
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <button className="btn btn-primary" onClick={download} disabled={busy}>
              <FileDown size={15} /> {busy ? "Building the report…" : "Download PDF report"}
            </button>
            <span className="text-xs text-muted">Saved as mini-soar-report.pdf</span>
          </div>
          {err && <div className="mt-3 text-sm text-critical" role="alert">Could not build the report: {err}</div>}
        </Section>
      </div>
    </div>
  );
}
