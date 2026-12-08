"use client";
import { useEffect, useState } from "react";
import { useSession } from "@/components/AuthGate";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { enablePush } from "@/lib/push";
import { Empty, Section, Badge, Note } from "@/lib/ui";
import { QrCode, Bell, Network, Activity, CheckCircle2, AlertTriangle, MinusCircle, Users } from "lucide-react";

function StatusRow({ state, label, children }: { state: "ok" | "warn" | "off"; label: string; children: React.ReactNode }) {
  const icon = state === "ok" ? <CheckCircle2 size={17} className="text-low" />
    : state === "warn" ? <AlertTriangle size={17} className="text-high" />
    : <MinusCircle size={17} className="text-muted" />;
  return (
    <li className="flex gap-3 py-3">
      <span className="mt-0.5 shrink-0">{icon}</span>
      <div className="min-w-0">
        <div className="text-sm font-semibold">{label}</div>
        <div className="text-sm text-muted mt-0.5">{children}</div>
      </div>
    </li>
  );
}

// What the scores and CVE matches rest on right now (from the API /status).
function EngineCard() {
  const [h, setH] = useState<any>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api.status().then(setH).catch((e: any) => setErr(e.message));
  }, []);
  return (
    <Section title={<span className="inline-flex items-center gap-2"><Activity size={16} className="text-accent-ink" /> Engine status</span>}
      sub="What the risk scores and CVE matches are based on right now.">
      {err && <Note tone="critical" title="The engine is not reachable">{err}</Note>}
      {!h && !err && <div className="text-sm text-muted">Checking…</div>}
      {h && (
        <ul className="divide-y divide-edge -my-3">
          <StatusRow state={h.model?.trained ? "ok" : "warn"} label="Risk scoring">
            {h.model?.trained
              ? <>Exploit model trained on real data (NVD, EPSS, CISA KEV), blended with EPSS
                  {h.model.metrics?.blend_w != null && ` (model share ${Math.round(h.model.metrics.blend_w * 100)}%)`}.
                  {h.model.metrics?.test_pr_auc != null && ` Test PR-AUC ${Number(h.model.metrics.test_pr_auc).toFixed(4)}.`}</>
              : <>EPSS only: the exploit model is not available{h.model?.torch_installed === false ? " (PyTorch not installed)" : ""}.</>}
          </StatusRow>
          <StatusRow state={h.intel?.cves && h.intel?.kev && h.intel?.epss && !h.intel?.stale ? "ok" : "warn"} label="CVE database">
            {h.intel?.cves ?? 0} CVEs, {h.intel?.kev ?? 0} on CISA KEV, {h.intel?.epss ?? 0} EPSS scores.
            {!(h.intel?.cves && h.intel?.kev && h.intel?.epss) && <> Run <code className="ident">run.bat update</code> to download them.</>}
            {h.intel?.stale && (
              <div className="text-high mt-1">
                {(h.intel.stale_feeds || []).map((f: string) => f.toUpperCase()).join(" and ")} not updated in the last{" "}
                {h.intel.stale_after_days ?? 7} days (KEV {fmtDay(h.intel.last_sync?.kev)}, EPSS {fmtDay(h.intel.last_sync?.epss)}).
                Run <code className="ident">run.bat update</code> so exploit data is current.
              </div>
            )}
          </StatusRow>
          <StatusRow state={h.tools?.nuclei && h.tools?.netexec ? "ok" : "warn"} label="Scan tools">
            Nuclei {h.tools?.nuclei ? "ready" : "not installed"}, NetExec {h.tools?.netexec ? "ready" : "not installed"}.
            {!(h.tools?.nuclei && h.tools?.netexec) && <> Run <code className="ident">run.bat update</code> to install them.</>}
          </StatusRow>
          <StatusRow state={h.push?.configured ? "ok" : "off"} label="Push notifications">
            {h.push?.configured ? "Ready." : "Not set up (optional: VAPID keys in .env)."}
          </StatusRow>
          <StatusRow state={h.cloud ? "ok" : "warn"} label="Cloud database">
            {h.cloud ? "Connected." : "Not connected."}
          </StatusRow>
        </ul>
      )}
    </Section>
  );
}

function fmtDay(iso?: string) {
  return iso ? new Date(iso).toLocaleDateString() : "never";
}

function ScopeCard() {
  const [cur, setCur] = useState<any>(null);
  const [ranges, setRanges] = useState("");
  const [deny, setDeny] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [note, setNote] = useState("");
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    try {
      const r = await api.getScope();
      setCur(r);
      setRanges(r.allowed_ranges.join(", "));
      setDeny(r.deny_hosts.filter((d: string) => !r.engine_ips.includes(d)).join(", "));
      setAuthorized(r.authorized);
      setNote(r.note || "");
    } catch (e: any) {
      setMsg(`Engine not reachable: ${e.message}`);
    }
  }
  useEffect(() => { load(); }, []);

  function pickNetwork(n: any) {
    // suggest: scan the network, never the gateway (.1) or the engine itself
    setRanges(n.network);
    const gw = n.network.split("/")[0].replace(/\.\d+$/, ".1");
    setDeny(gw);
    setAuthorized(false);
    setMsg(`Selected ${n.network}. Confirm authorization, enter your 2FA code and save.`);
  }

  async function save() {
    setBusy(true); setMsg("");
    try {
      const split = (t: string) => t.split(",").map((x) => x.trim()).filter(Boolean);
      const r = await api.setScope({
        totp_code: code, allowed_ranges: split(ranges),
        deny_hosts: split(deny), authorized, authorization_note: note,
      });
      setMsg(`Saved. Scope: ${r.allowed_ranges.join(", ")}, ${r.authorized ? "authorized" : "NOT authorized (scans blocked)"}.`);
      setCode("");
      load();
    } catch (e: any) {
      setMsg(`Refused: ${e.message}`);
    } finally { setBusy(false); }
  }

  return (
    <Section title={<span className="inline-flex items-center gap-2"><Network size={16} className="text-accent-ink" /> Network scope</span>}
      sub="Scans and fixes only ever touch these ranges. Use only your own lab or a network you have written permission to test. Admin and 2FA required; every change is audit-logged.">
      {cur && (
        <div className={`rounded-ctl border px-4 py-3 mb-5 text-sm space-y-1 ${cur.authorized ? "border-low/30 bg-low/[0.06]" : "border-critical/30 bg-critical/[0.06]"}`}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted">In force now:</span>
            <span className="ident font-semibold">{cur.allowed_ranges.join(", ") || "none"}</span>
            {cur.authorized ? <Badge tone="low">Authorized</Badge> : <Badge tone="critical">Not authorized: scans blocked</Badge>}
            <span className="text-xs text-muted">(set in {cur.source})</span>
          </div>
          <div><span className="text-muted">Never touched:</span> <span className="ident">{cur.deny_hosts.join(", ") || "-"}</span></div>
          {cur.note && <div><span className="text-muted">Authorization:</span> {cur.note}</div>}
          {!cur.env_master_switch && <div className="text-critical font-medium">AUTHORIZED_LAB_ONLY is not true in .env, so nothing can run.</div>}
          {!cur.editable && <div className="text-high font-medium">SCOPE_SOURCE=env: change the scope in .env on the engine.</div>}
        </div>
      )}
      {cur?.detected?.length > 0 && (
        <div className="mb-5">
          <div className="label">Networks the engine is connected to</div>
          <div className="flex flex-wrap gap-2">
            {cur.detected.filter((n: any) => n.private).map((n: any) => (
              <button key={n.iface + n.network} className="btn btn-sm" onClick={() => pickNetwork(n)}
                title="Use this network as the scope">
                <span className="font-medium">{n.iface}</span>
                <span className="ident text-xs">{n.network}</span>
              </button>
            ))}
          </div>
          <div className="hint">Pick one to fill the form. The gateway (.1) is added to the never-touch list.</div>
        </div>
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <label className="label" htmlFor="sc-ranges">Allowed ranges</label>
          <input id="sc-ranges" className="input w-full font-mono"
            placeholder="192.168.110.0/24" value={ranges} onChange={(e) => setRanges(e.target.value)} />
          <div className="hint">Comma separated, /{cur?.max_prefix ?? 22} or smaller.</div>
        </div>
        <div>
          <label className="label" htmlFor="sc-deny">Never touch these IPs</label>
          <input id="sc-deny" className="input w-full font-mono"
            placeholder="192.168.110.1" value={deny} onChange={(e) => setDeny(e.target.value)} />
          <div className="hint">Gateway, your own PC. The engine itself is added automatically.</div>
        </div>
      </div>
      <label className="mt-4 flex items-start gap-3 rounded-ctl border border-edge bg-panel2 px-4 py-3 text-sm cursor-pointer">
        <input type="checkbox" className="check mt-0.5" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
        <span><span className="font-semibold">I own this network or have written permission to scan and fix it.</span>
          <span className="block text-muted mt-0.5">Without this, every scan and fix is blocked.</span></span>
      </label>
      <div className="mt-4">
        <label className="label" htmlFor="sc-note">Who authorized it</label>
        <input id="sc-note" className="input w-full"
          placeholder="e.g. Own VirtualBox lab, or: Written permission from <name>, <date>"
          value={note} onChange={(e) => setNote(e.target.value)} />
      </div>
      <div className="mt-5 flex flex-wrap items-end gap-3 border-t border-edge pt-4">
        <div>
          <label className="label" htmlFor="sc-code">2FA code</label>
          <input id="sc-code" className="input otp w-40"
            placeholder="000000" maxLength={6} inputMode="numeric" value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
        </div>
        <button className="btn btn-primary" onClick={save}
          disabled={busy || code.length < 6 || !ranges.trim() || cur?.editable === false}>
          {busy ? "Saving…" : "Save scope"}
        </button>
      </div>
      {msg && <div className={`text-sm mt-3 ${msg.startsWith("Refused") || msg.startsWith("Engine") ? "text-critical" : "text-ink/90"}`} role="status">{msg}</div>}
    </Section>
  );
}

export default function SettingsPage() {
  const profiles = useTable<any>("profiles", { realtime: false });
  const session = useSession();
  const [qr, setQr] = useState("");
  const [currentCode, setCurrentCode] = useState("");
  const [totpMsg, setTotpMsg] = useState("");
  const [pushMsg, setPushMsg] = useState("");

  async function enroll() {
    setTotpMsg("");
    try {
      const r = await api.enrollTotp(currentCode);
      setQr(r.qr);
      setCurrentCode("");
      setTotpMsg("Scan this QR now. Any older entry for Mini-SOAR in your authenticator app no longer works: delete it.");
    } catch (e: any) {
      setQr("");
      setTotpMsg(e.message);
    }
  }

  async function subscribePush() {
    setPushMsg("Requesting permission…");
    try {
      const ok = await enablePush();
      setPushMsg(ok ? "Push enabled on this device." : "Push not available / denied.");
    } catch (e: any) {
      setPushMsg(e.message);
    }
  }

  const ROLE_TONE: Record<string, "accent" | "info" | "neutral"> = { admin: "accent", analyst: "info", viewer: "neutral" };

  return (
    <div>
      <Topbar title="Settings" />
      <div className="p-4 sm:p-6 space-y-5 max-w-4xl">
        <ConfigNotice />

        <EngineCard />

        <ScopeCard />

        <div className="grid gap-5 lg:grid-cols-2">
          <Section title={<span className="inline-flex items-center gap-2"><QrCode size={16} className="text-accent-ink" /> Two-factor authentication</span>}
            sub={<>Needed to approve fixes, roll them back and change the scope. Only for your own account ({session?.user?.email || "signed-in user"}).</>}>
            <ol className="text-sm space-y-1.5 mb-4 list-decimal pl-5 text-ink/90">
              <li>Press Generate QR.</li>
              <li>Scan it with Google Authenticator or a similar app.</li>
              <li>Use the 6-digit code when you approve a fix.</li>
            </ol>
            <div className="flex flex-wrap items-end gap-2">
              <div>
                <label className="label" htmlFor="totp-cur">Current code <span className="font-normal text-muted">(only to replace)</span></label>
                <input id="totp-cur" className="input otp w-40"
                  placeholder="000000" maxLength={6} inputMode="numeric" value={currentCode}
                  onChange={(e) => setCurrentCode(e.target.value.replace(/\D/g, ""))} />
              </div>
              <button className="btn btn-primary" onClick={enroll} disabled={!session}>Generate QR</button>
            </div>
            <p className="hint">
              First time: leave the code empty. Lost the phone? On the engine PC run{" "}
              <code className="ident">run.bat totp-reset your@email</code>.
            </p>
            {totpMsg && <div className="text-sm mt-2" role="status">{totpMsg}</div>}
            {qr && <img src={qr} alt="QR code for your authenticator app" className="mt-3 w-44 h-44 rounded-ctl bg-white p-2 border border-edge" />}
          </Section>

          <Section title={<span className="inline-flex items-center gap-2"><Bell size={16} className="text-accent-ink" /> Alerts on this device</span>}
            sub="Get a notification for rogue devices, exploited CVEs, missed deadlines and failed fixes, even when this tab is closed.">
            <button className="btn" onClick={subscribePush}><Bell size={15} /> Enable push on this device</button>
            {pushMsg && <div className="text-sm mt-2" role="status">{pushMsg}</div>}
          </Section>
        </div>

        <Section flush title={<span className="inline-flex items-center gap-2"><Users size={16} className="text-accent-ink" /> Users and roles</span>}
          sub="Viewer can look, analyst can scan and plan fixes, admin can approve. Users are added in Supabase.">
          {profiles.rows.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th className="th">Email</th><th className="th">Role</th><th className="th">2FA</th></tr></thead>
                <tbody>
                  {profiles.rows.map((p) => (
                    <tr key={p.id} className="row-hover">
                      <td className="td text-sm">{p.email}</td>
                      <td className="td"><Badge tone={ROLE_TONE[p.role] || "neutral"}>{p.role}</Badge></td>
                      <td className="td text-sm">{p.totp_enrolled ? <span className="text-low font-medium">Set up</span> : <span className="text-muted">Not set up</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty msg="No users visible" hint="A viewer only sees their own account." />
          )}
        </Section>
      </div>
    </div>
  );
}
