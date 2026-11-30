"use client";
import { useCallback, useEffect, useState } from "react";
import Topbar from "@/components/Topbar";
import ConfigNotice from "@/components/ConfigNotice";
import TopologyGraph, { riskColor, edgeColor } from "@/components/TopologyGraph";
import { api } from "@/lib/api";
import { getSupabase } from "@/lib/supabaseClient";
import { useColors } from "@/lib/theme";
import { Empty, Section, GradeBadge, Badge, Note, Term } from "@/lib/ui";
import { MousePointerClick } from "lucide-react";

// tables whose changes redraw the graph (Supabase Realtime)
const LIVE_TABLES = ["assets", "services", "vulnerabilities", "component_dependencies"];

function Legend() {
  const c = useColors();
  const dots = [
    { label: "Critical (80+)", color: riskColor(c, 90) },
    { label: "High (60-79)", color: riskColor(c, 70) },
    { label: "Medium (40-59)", color: riskColor(c, 50) },
    { label: "Low (1-39)", color: riskColor(c, 10) },
    { label: "No findings", color: riskColor(c, 0) },
  ];
  const lines = [
    { label: "Runs on the host", kind: "has", dashed: false },
    { label: "Uses its data", kind: "data", dashed: false },
    { label: "Calls it", kind: "interaction", dashed: false },
    { label: "Logs in to it (network)", kind: "network", dashed: true },
  ];
  return (
    <div className="flex flex-wrap gap-x-6 gap-y-3 text-xs text-ink/85">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="font-semibold text-muted">Risk</span>
        {dots.map((d) => (
          <span key={d.label} className="inline-flex items-center gap-1.5">
            <span className="h-3 w-3 rounded-full" style={{ background: d.color }} />{d.label}
          </span>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="font-semibold text-muted">Lines</span>
        {lines.map((l) => (
          <span key={l.label} className="inline-flex items-center gap-1.5">
            <span className="w-5 border-t-2" style={{ borderColor: edgeColor(c, l.kind), borderStyle: l.dashed ? "dashed" : "solid" }} />
            {l.label}
          </span>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="font-semibold text-muted">Shapes</span>
        <span>Square = device</span><span>Hexagon = operating system</span><span>Circle = service</span>
        <span className="inline-flex items-center gap-1.5"><span className="h-3 w-3 rounded-sm border-[3px] border-critical" />Red frame = rogue</span>
      </div>
    </div>
  );
}

export default function TopologyPage() {
  const [graph, setGraph] = useState<any>(null);
  const [err, setErr] = useState("");
  const [updated, setUpdated] = useState<string>("");
  const [selected, setSelected] = useState<any>(null);

  const load = useCallback(() => {
    api.topology()
      .then((g) => { setGraph(g); setErr(""); setUpdated(new Date().toLocaleTimeString()); })
      .catch((e) => setErr(e.message));
  }, []);

  useEffect(() => {
    load();
    const sb = getSupabase();
    if (!sb) return;
    // a scan writes hundreds of rows: redraw at most once every 2 seconds
    let timer: ReturnType<typeof setTimeout> | null = null;
    const channel = sb.channel(`topology-${Math.random().toString(36).slice(2)}`);
    for (const table of LIVE_TABLES) {
      channel.on("postgres_changes", { event: "*", schema: "public", table }, () => {
        if (timer) clearTimeout(timer);
        timer = setTimeout(load, 2000);
      });
    }
    channel.subscribe();
    return () => {
      if (timer) clearTimeout(timer);
      sb.removeChannel(channel);
    };
  }, [load]);

  const hosts = (graph?.nodes || []).filter((n: any) => n.type === "host");

  return (
    <div>
      <Topbar title="Topology" />
      <div className="p-4 sm:p-6 space-y-5">
        <ConfigNotice />
        {err && <Note tone="critical" title="The topology could not be loaded">{err}</Note>}
        <div className="grid xl:grid-cols-[minmax(0,1fr)_320px] gap-5 items-start">
          <Section title="Network map"
            sub="Devices, the software on them, and the dependencies Patch Prioritization uses."
            actions={
              <span className="inline-flex items-center gap-2 text-xs text-muted">
                <span className="h-2 w-2 rounded-full bg-low" aria-hidden /> Live, updated {updated || "–"}
              </span>
            }>
            {graph?.nodes?.length ? (
              <TopologyGraph graph={graph} onSelect={setSelected} />
            ) : (
              <Empty msg="No devices yet" hint="Run a scan: the map fills in by itself." />
            )}
            <div className="mt-4"><Legend /></div>
          </Section>

          <div className="space-y-5 xl:sticky xl:top-[88px]">
            <Section title="Selected">
              {selected ? (
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
                  <dt className="text-muted">Name</dt><dd className="font-medium">{selected.label}</dd>
                  <dt className="text-muted">Id</dt><dd className="ident text-xs break-all">{selected.id}</dd>
                  <dt className="text-muted">Kind</dt>
                  <dd>{selected.type === "host" ? "Device" : selected.type === "os" ? "Operating system" : "Service"}</dd>
                  <dt className="text-muted"><Term k="crs">Risk</Term></dt><dd className="font-semibold tabular-nums">{selected.risk}</dd>
                  {selected.type === "host" && (
                    <>
                      <dt className="text-muted">Grade</dt>
                      <dd className="flex items-center gap-2"><GradeBadge grade={selected.grade} /> {selected.rogue && <Badge tone="critical">Rogue</Badge>}</dd>
                      <dt className="text-muted">OS</dt><dd>{selected.os || "unknown"}</dd>
                    </>
                  )}
                  {selected.type !== "host" && (
                    <>
                      <dt className="text-muted">Findings</dt>
                      <dd>{selected.findings} {selected.kev ? <Badge tone="critical" className="ml-1">{selected.kev} KEV</Badge> : null}</dd>
                    </>
                  )}
                </dl>
              ) : (
                <div className="flex items-center gap-2 text-sm text-muted">
                  <MousePointerClick size={16} /> Click a node on the map to see its details.
                </div>
              )}
            </Section>
            <Section flush title="Devices by risk">
              {hosts.length ? (
                <ul className="divide-y divide-edge border-t border-edge">
                  {[...hosts].sort((a: any, b: any) => b.risk - a.risk).map((h: any) => (
                    <li key={h.id}>
                      <button className="w-full flex items-center gap-3 px-5 py-2.5 text-left hover:bg-panel2/70"
                        onClick={() => setSelected(h)}>
                        <GradeBadge grade={h.grade} />
                        <span className="ident flex-1">{h.ip}</span>
                        {h.rogue && <Badge tone="critical">Rogue</Badge>}
                        <span className="text-sm font-semibold tabular-nums">{h.risk}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : <Empty msg="No devices" />}
            </Section>
          </div>
        </div>
      </div>
    </div>
  );
}
