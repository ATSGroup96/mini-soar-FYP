"use client";
import { useState } from "react";
import { ShieldCheck, ShieldOff } from "lucide-react";
import Topbar from "@/components/Topbar";
import { api } from "@/lib/api";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { GradeBadge, RiskBar, Empty, Badge, Section, Note, Term, fmtTime, ipOnly } from "@/lib/ui";

export default function AssetsPage() {
  const { rows, loading } = useTable<any>("assets", { orderBy: "risk_score" });
  const [critMsg, setCritMsg] = useState("");
  const [authz, setAuthz] = useState<Record<string, boolean>>({});

  // rogue-device workflow: an admin approves a device (or withdraws approval)
  async function authorize(ip: string, yes: boolean) {
    setCritMsg("");
    try {
      await api.authorizeAsset(ip, yes);
      setAuthz((m) => ({ ...m, [ip]: yes }));
      setCritMsg(yes ? `${ip} is now an authorized device (no longer rogue).`
                     : `${ip} is no longer authorized and shows as rogue.`);
    } catch (e: any) {
      setCritMsg(e.message);
    }
  }

  const rogue = rows.filter((a) => (authz[ipOnly(a.ip)] !== undefined ? !authz[ipOnly(a.ip)] : a.is_rogue)).length;

  return (
    <div>
      <Topbar title="Assets" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        {critMsg && <Note tone="accent">{critMsg}</Note>}

        <Section flush
          title={`${rows.length} ${rows.length === 1 ? "device" : "devices"} found`}
          sub={rogue ? `${rogue} not authorized yet. Approve the ones that belong in the lab.` : "All devices are authorized."}>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="th">Device</th>
                  <th className="th">Operating system</th>
                  <th className="th"><Term k="grade">Grade</Term></th>
                  <th className="th">Risk</th>
                  <th className="th"><Term k="rogue">Approval</Term></th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => {
                  const ip = ipOnly(a.ip);
                  const ok = authz[ip] ?? !!a.is_authorized;
                  const isRogue = authz[ip] !== undefined ? !authz[ip] : a.is_rogue;
                  return (
                    <tr key={a.id} className="row-hover align-top">
                      <td className="td">
                        <div className="ident font-semibold">{ip}</div>
                        <div className="text-xs text-muted mt-0.5">
                          {a.hostname || "no hostname"}
                          {a.mac && <span className="ident text-xs ml-2">{a.mac}</span>}
                        </div>
                        <div className="text-xs text-muted mt-0.5">Last seen {fmtTime(a.last_seen)}</div>
                      </td>
                      <td className="td text-sm max-w-[220px]">{a.os_guess || <span className="text-muted">unknown</span>}</td>
                      <td className="td"><GradeBadge grade={a.risk_grade} /></td>
                      <td className="td"><RiskBar score={a.risk_score} /></td>
                      <td className="td">
                        <div className="flex flex-col items-start gap-2">
                          {isRogue ? (
                            <Badge tone="critical">Rogue</Badge>
                          ) : ok ? (
                            <Badge tone="low">Authorized</Badge>
                          ) : (
                            <Badge>Known</Badge>
                          )}
                          <button className="btn btn-sm" onClick={() => authorize(ip, !ok)}
                            title="Admin only. Approving a device stops the rogue alert; a MAC change withdraws it again.">
                            {ok ? <><ShieldOff size={14} /> Revoke</> : <><ShieldCheck size={14} /> Authorize</>}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {!loading && !rows.length && <Empty msg="No devices found yet" hint="Press Run scan to discover the devices in the authorized scope." />}
        </Section>
      </div>
    </div>
  );
}
