"use client";
import { useState } from "react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import PrioritizationPanel from "@/components/PrioritizationPanel";
import FixImpact from "@/components/FixImpact";
import { api, Fix } from "@/lib/api";
import { Section, ACTION_LABEL } from "@/lib/ui";
import { FlaskConical } from "lucide-react";

const TYPES = ["block_port", "stop_service", "disable_account", "patch_cve"];
const PLACEHOLDER: Record<string, string> = {
  block_port: "e.g. 21,6667,3632",
  stop_service: "e.g. telnet or 23",
  disable_account: "port, e.g. 22",
  patch_cve: "e.g. CVE-2011-2523",
};
const VALUE_LABEL: Record<string, string> = {
  block_port: "Port(s)",
  stop_service: "Service(s)",
  disable_account: "Port(s) of the account",
  patch_cve: "CVE id(s)",
};

export default function PrioritizationPage() {
  const [target, setTarget] = useState("");
  const [fixType, setFixType] = useState("block_port");
  const [fixVal, setFixVal] = useState("");
  const [preview, setPreview] = useState<any>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function show(ip: string, fixes: Fix[]) {
    setBusy(true);
    setErr("");
    setPreview(null);
    try {
      setPreview(await api.fixPreview(ip.trim(), fixes));
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  function fromForm() {
    // several values separated by commas = several fixes previewed together
    const fixes = fixVal.split(",").map((v) => v.trim()).filter(Boolean).map((v) => {
      const params: Record<string, unknown> =
        fixType === "patch_cve" ? { cve_id: v }
          : fixType === "stop_service" ? { service: v }
          : { port: parseInt(v, 10) };
      return { type: fixType, params };
    });
    show(target, fixes);
  }

  return (
    <div>
      <Topbar title="Patch prioritization" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        <div className="grid xl:grid-cols-[minmax(0,1fr)_380px] gap-5 items-start">
          <PrioritizationPanel onPreview={(ip, fix) => { setTarget(ip); show(ip, [fix]); }} />
          <div className="space-y-5 xl:sticky xl:top-[88px]">
            <Section
              title={<span className="inline-flex items-center gap-2"><FlaskConical size={16} className="text-accent-ink" /> Fix Impact Preview</span>}
              sub="See what a fix would change before anyone approves it. Press Preview on a ranked fix, or try your own here. Nothing is executed.">
              <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (target && fixVal) fromForm(); }}>
                <div>
                  <label className="label" htmlFor="pv-ip">Device IP</label>
                  <input id="pv-ip" className="input w-full font-mono"
                    placeholder="e.g. 192.168.56.101" value={target}
                    onChange={(e) => setTarget(e.target.value)} />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="label" htmlFor="pv-type">Fix</label>
                    <select id="pv-type" className="select w-full"
                      value={fixType} onChange={(e) => { setFixType(e.target.value); setFixVal(""); }}>
                      {TYPES.map((t) => <option key={t} value={t}>{ACTION_LABEL[t]}</option>)}
                    </select>
                  </div>
                  <div>
                    <label className="label" htmlFor="pv-val">{VALUE_LABEL[fixType]}</label>
                    <input id="pv-val" className="input w-full font-mono"
                      placeholder={PLACEHOLDER[fixType]} value={fixVal}
                      onChange={(e) => setFixVal(e.target.value)} />
                  </div>
                </div>
                <div className="hint -mt-1">Separate several values with commas to preview them together.</div>
                <button type="submit" className="btn btn-primary w-full" disabled={busy || !target || !fixVal}>
                  {busy ? "Working it out…" : "Preview the fix"}
                </button>
              </form>
              {err && <div className="mt-3 text-sm text-critical" role="alert">{err}</div>}
            </Section>
            {preview && <FixImpact p={preview} />}
          </div>
        </div>
      </div>
    </div>
  );
}
