"use client";
// Settings: is every part of the scanner working, which network it may touch,
// and who can use the dashboard.
import { useEffect, useState } from "react";
import { Socket } from "@/components/PortPanel";
import { useTable } from "@/lib/useData";
import { api } from "@/lib/api";
import { fmtDate } from "@/lib/risk";

const OK = "#3E9E78";
const BAD = "#FF5A3C";
const ROLE: Record<string, string> = { admin: "Admin", analyst: "Analyst", viewer: "Viewer" };

function Part({ ok, name, state, children }: { ok: boolean; name: string; state: string; children: React.ReactNode }) {
  return (
    <li style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "13px 0", borderBottom: "1px solid var(--ln)" }}>
      <span style={{ marginTop: 2 }}><Socket size={30} fill={ok ? OK : BAD} line="#17252B" pin="#17252B" /></span>
      <div><b style={{ fontWeight: 600, fontSize: 18 }}>{name}: {state}</b><br />{children}</div>
    </li>
  );
}

function Line({ a, children }: { a: string; children: React.ReactNode }) {
  return (
    <div style={{ display: "flex", flexWrap: "wrap", gap: "2px 20px", padding: "11px 0", borderBottom: "1px solid var(--ln)" }}>
      <dt style={{ flex: "0 0 130px", fontWeight: 600 }}>{a}</dt><dd style={{ flex: "1 1 260px", margin: 0 }}>{children}</dd>
    </div>
  );
}

export default function SettingsPage() {
  const profiles = useTable<{ id: string; email: string; role: string }>("profiles", { realtime: false });
  const [st, setSt] = useState<any>(null);
  const [scope, setScope] = useState<any>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api.status().then(setSt).catch((e) => setErr(e.message));
    api.getScope().then(setScope).catch((e) => setErr(e.message));
  }, []);

  const model = st?.model;
  const intel = st?.intel;
  const w = model?.metrics?.blend_w;
  const intelOk = Boolean(intel?.cves && intel?.kev && intel?.epss && !intel?.stale);
  const allOk = st && model?.trained && intelOk && st.tools?.nuclei && st.tools?.netexec && st.cloud && scope?.authorized;

  return (
    <>
      <h1 className="h1">{err ? "The scanner is not reachable" : !st || !scope ? "Checking the scanner" : allOk ? "Everything is ready for a scan" : "Something needs attention"}</h1>
      <p className="lede">{err ? `Start Mini-SOAR with run.bat, then reload this page. (${err})` : "The parts of the scanner, the network it may touch, and who can use it."}</p>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "30px 60px", alignItems: "flex-start" }}>
        <section style={{ flex: "1.15 1 520px", minWidth: 0 }}>
          <h2 className="h2">Parts of the scanner</h2>
          {st && (
            <ul style={{ margin: "8px 0 0", padding: 0, listStyle: "none", borderTop: "2px solid var(--st)" }}>
              <Part ok={Boolean(model?.trained)} name="ML model" state={model?.trained ? "ready" : "not in use"}>
                {model?.trained
                  ? `Trained by us on real attack data (NVD, EPSS, CISA KEV).${w != null ? ` It decides ${Math.round(w * 100)}% of the chance of attack, and the public EPSS score decides ${100 - Math.round(w * 100)}%.` : ""}`
                  : `The chance of attack comes from EPSS only${model?.torch_installed === false ? ", because PyTorch is not installed" : ""}. Run run.bat update.`}
              </Part>
              <Part ok={intelOk} name="CVE database" state={intelOk ? "up to date" : intel?.cves ? "old" : "empty"}>
                {`${(intel?.cves ?? 0).toLocaleString("en")} CVEs for the software in our lab, ${(intel?.kev ?? 0).toLocaleString("en")} known attacked CVEs (KEV) and ${(intel?.epss ?? 0).toLocaleString("en")} EPSS scores.`}
                {intel?.last_sync?.epss && ` Updated ${fmtDate(intel.last_sync.epss)}.`}
                {!intelOk && " Run run.bat update to download the latest data."}
              </Part>
              <Part ok={Boolean(st.tools?.nuclei)} name="Nuclei" state={st.tools?.nuclei ? "ready" : "not installed"}>
                Looks for default logins, weak set-ups and open admin pages.{!st.tools?.nuclei && " Run run.bat update to install it."}
              </Part>
              <Part ok={Boolean(st.tools?.netexec)} name="NetExec" state={st.tools?.netexec ? "ready" : "not installed"}>
                Checks Windows-style file sharing (SMB), read only.{!st.tools?.netexec && " Run run.bat update to install it."}
              </Part>
              <Part ok={Boolean(st.cloud)} name="Online database" state={st.cloud ? "connected" : "not connected"}>
                {st.cloud ? "Supabase keeps the results and the user accounts." : "Check the Supabase keys in .env and the internet connection."}
              </Part>
            </ul>
          )}
        </section>
        <div style={{ flex: "1 1 440px", minWidth: 0 }}>
          <section>
            <h2 className="h2">Allowed network</h2>
            {scope && (
              <dl style={{ margin: "8px 0 0", borderTop: "2px solid var(--st)" }}>
                <Line a="May scan">{(scope.allowed_ranges || []).join(", ") || "nothing"}</Line>
                <Line a="Never scans">{(scope.deny_hosts || []).join(", ") || "no address"}</Line>
                <Line a="Permission">{scope.authorized ? "Given. Without it, no scan can start." : "Not given, so no scan can start."}
                  {scope.env_master_switch === false && " AUTHORIZED_LAB_ONLY is not true in .env."}</Line>
              </dl>
            )}
            <p style={{ margin: "8px 0 0" }}>
              {st?.scope_source === "dashboard"
                ? "These rules are kept in the online database (SCOPE_SOURCE=dashboard in .env)."
                : "These rules are set in the .env file on the scanner PC, so nobody can change them from this page."}
            </p>
          </section>
          <section style={{ marginTop: 28 }}>
            <h2 className="h2">Users</h2>
            <table className="tbl" style={{ marginTop: 8 }}>
              <thead><tr><th scope="col" style={{ width: "62%" }}>Email</th><th scope="col">Role</th></tr></thead>
              <tbody>
                {profiles.rows.map((p) => <tr key={p.id}><td>{p.email}</td><td>{ROLE[p.role] || p.role}</td></tr>)}
              </tbody>
            </table>
            <p style={{ margin: "10px 0 0" }}>
              <b style={{ fontWeight: 600 }}>Viewer</b> can look. <b style={{ fontWeight: 600 }}>Analyst</b> can also run scans.{" "}
              <b style={{ fontWeight: 600 }}>Admin</b> can also approve devices and sees every user. New users are added in Supabase.
            </p>
          </section>
        </div>
      </div>
    </>
  );
}
