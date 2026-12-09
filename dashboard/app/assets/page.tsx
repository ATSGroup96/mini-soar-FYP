"use client";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { GradeBadge, RiskBar, Empty, Section, Term, fmtTime, ipOnly } from "@/lib/ui";

export default function AssetsPage() {
  const { rows, loading } = useTable<any>("assets", { orderBy: "risk_score" });
  return (
    <div>
      <Topbar title="Assets" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />

        <Section flush
          title={`${rows.length} ${rows.length === 1 ? "device" : "devices"} found`}
          sub="Devices found by the last scan, with their operating system and ML risk.">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="th">Device</th>
                  <th className="th">Operating system</th>
                  <th className="th"><Term k="grade">Grade</Term></th>
                  <th className="th">Risk</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => {
                  const ip = ipOnly(a.ip);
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
