"use client";
import { useEffect, useRef } from "react";
import { useColors, type Colors } from "@/lib/theme";

type Node = { id: string; label: string; type: string; risk?: number; [k: string]: any };
type Graph = {
  nodes: Node[];
  edges: { source: string; target: string; kind: string }[];
};

export function riskColor(c: Colors, r = 0) {
  if (r >= 80) return c.critical;
  if (r >= 60) return c.high;
  if (r >= 40) return c.medium;
  if (r > 0) return c.low;
  return c.muted;
}

export function edgeColor(c: Colors, kind: string) {
  return ({ has: c.edge, data: c.high, interaction: c.info, network: c.accent } as Record<string, string>)[kind] || c.muted;
}

export default function TopologyGraph({ graph, onSelect }: {
  graph: Graph; onSelect?: (n: Node | null) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const c = useColors();

  useEffect(() => {
    let cy: any;
    let cancelled = false;
    (async () => {
      const cytoscape = (await import("cytoscape")).default;
      if (cancelled || !ref.current) return;
      const ids = new Set(graph.nodes.map((n) => n.id));
      cy = cytoscape({
        container: ref.current,
        elements: [
          ...graph.nodes.map((n) => ({ data: { ...n, risk: n.risk ?? 0 } })),
          ...graph.edges
            .filter((e) => ids.has(e.source) && ids.has(e.target))
            .map((e, i) => ({ data: { id: `e${i}`, source: e.source, target: e.target, kind: e.kind } })),
        ],
        style: [
          {
            selector: "node",
            style: {
              label: "data(label)", color: c.ink, "font-size": 10, "font-family": "Segoe UI, system-ui, sans-serif",
              "text-valign": "bottom", "text-margin-y": 6,
              "text-background-color": c.panel, "text-background-opacity": 0.85, "text-background-padding": "2px",
              width: 22, height: 22,
              "background-color": (ele: any) => riskColor(c, ele.data("risk")),
              "border-width": 2, "border-color": c.panel,
            },
          },
          {
            selector: 'node[type="host"]',
            style: { shape: "round-rectangle", width: 48, height: 48, "font-size": 12, "font-weight": 600 },
          },
          {
            selector: 'node[type="os"]',
            style: { shape: "hexagon", width: 28, height: 28 },
          },
          { selector: "node[?rogue]", style: { "border-color": c.critical, "border-width": 4, "border-style": "double" } },
          { selector: "node:selected", style: { "overlay-color": c.accent, "overlay-opacity": 0.18, "overlay-padding": 6 } },
          {
            selector: "edge",
            style: {
              width: (ele: any) => (ele.data("kind") === "has" ? 1.2 : 2.2),
              "line-color": (ele: any) => edgeColor(c, ele.data("kind")),
              "target-arrow-color": (ele: any) => edgeColor(c, ele.data("kind")),
              "target-arrow-shape": (ele: any) => (ele.data("kind") === "has" ? "none" : "triangle"),
              "curve-style": "bezier",
              "line-style": (ele: any) => (ele.data("kind") === "network" ? "dashed" : "solid"),
            },
          },
        ],
        // more spacing than the default so service labels do not overlap
        layout: {
          name: "cose", animate: false, padding: 30, nodeOverlap: 24, componentSpacing: 90,
          nodeRepulsion: () => 14000, idealEdgeLength: () => 95,
        } as any,
      });
      cy.on("tap", "node", (evt: any) => onSelect?.(evt.target.data()));
      cy.on("tap", (evt: any) => { if (evt.target === cy) onSelect?.(null); });
    })();
    return () => {
      cancelled = true;
      if (cy) cy.destroy();
    };
  }, [graph, onSelect, c]);

  return <div ref={ref} className="w-full h-[540px] rounded-ctl bg-panel2/60 border border-edge" role="img" aria-label="Network topology graph" />;
}
