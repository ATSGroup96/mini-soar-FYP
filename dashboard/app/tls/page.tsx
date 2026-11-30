"use client";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import { useTable } from "@/lib/useData";
import { Empty, Section, Badge, StatCard } from "@/lib/ui";
import { useMemo } from "react";

// show just the CN of a long X.509 name (full name on hover)
function cn(name?: string) {
  if (!name) return "–";
  const m = name.match(/CN=([^,]+)/);
  return <span title={name}>{m ? m[1] : name}</span>;
}

const OLD_TLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"];

export default function TlsPage() {
  const { rows } = useTable<any>("tls_certs", { orderBy: "days_to_expiry", ascending: true });
  const assets = useTable<any>("assets");
  const ipOf = useMemo(() => {
    const m: Record<string, string> = {};
    assets.rows.forEach((a: any) => (m[a.id] = String(a.ip)));
    return m;
  }, [assets.rows]);
  const expired = rows.filter((c) => c.is_expired).length;
  const soon = rows.filter((c) => !c.is_expired && (c.days_to_expiry ?? 99) < 30).length;
  const weak = rows.filter((c) => c.weak_sig_alg || c.is_self_signed || OLD_TLS.includes(c.tls_version)).length;

  return (
    <div>
      <Topbar title="TLS certificates" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <StatCard label="Certificates checked" value={rows.length} />
          <StatCard label="Expired" value={expired} tone={expired ? "critical" : "low"} />
          <StatCard label="Expire within 30 days" value={soon} tone={soon ? "high" : "low"} />
          <StatCard label="Weak or self-signed" value={weak} tone={weak ? "high" : "low"} sub="old protocol, SHA-1 or no trusted issuer" />
        </div>
        <Section flush title="Certificates" sub="Soonest to expire first. Hover a name to see the full subject.">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="th">Service</th><th className="th">Issued to</th><th className="th">Issued by</th>
                  <th className="th">Expires</th><th className="th">Protocol</th><th className="th">Problems</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((c) => {
                  const days = c.days_to_expiry ?? 99;
                  return (
                    <tr key={c.id} className="row-hover">
                      <td className="td"><span className="ident">{(ipOf[c.asset_id] || "").split("/")[0]}</span><span className="ident text-muted">:{c.port}</span></td>
                      <td className="td text-sm">{cn(c.subject)}</td>
                      <td className="td text-sm text-muted">{cn(c.issuer)}</td>
                      <td className="td">
                        {c.is_expired ? <Badge tone="critical">Expired</Badge>
                          : days < 30 ? <Badge tone="high">in {c.days_to_expiry} days</Badge>
                          : <span className="text-sm">in {c.days_to_expiry ?? "?"} days</span>}
                      </td>
                      <td className="td text-sm">
                        {c.tls_version ? (OLD_TLS.includes(c.tls_version) ? <Badge tone="high">{c.tls_version}</Badge> : c.tls_version) : "–"}
                      </td>
                      <td className="td">
                        <div className="flex flex-wrap gap-1">
                          {c.is_self_signed && <Badge tone="medium" title="Not signed by a trusted authority">Self-signed</Badge>}
                          {c.weak_sig_alg && <Badge tone="high" title={c.weak_sig_alg}>Weak signature</Badge>}
                          {!c.is_self_signed && !c.weak_sig_alg && !c.is_expired && <span className="text-sm text-low">None</span>}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {!rows.length && <Empty msg="No certificates checked yet" hint="They are read on every scan from HTTPS, mail, LDAP and database ports." />}
        </Section>
      </div>
    </div>
  );
}
