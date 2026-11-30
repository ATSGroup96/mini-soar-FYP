"use client";
import { useEffect, useRef, useState } from "react";
import { Play, RefreshCw, Wifi, WifiOff } from "lucide-react";
import { api } from "@/lib/api";

type Scan = {
  state?: "idle" | "running" | "done" | "failed";
  meta?: { host_count?: number };
  uplink?: { rogue?: number };
  error?: string;
  by?: string;
};

// A scan runs in the background on the engine (POST /scan returns at once);
// the top bar polls GET /scan/status every 3 s until it is finished.
export default function Topbar({ title }: { title: string }) {
  const [scanning, setScanning] = useState(false);
  const [health, setHealth] = useState<{ authorized?: boolean; scope?: string[]; cloud?: boolean } | null>(null);
  const [msg, setMsg] = useState("");
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  function stopPolling() {
    if (timer.current) clearInterval(timer.current);
    timer.current = null;
  }

  function show(s: Scan) {
    if (s.state === "running") {
      setScanning(true);
      setMsg(s.by === "cli" ? "A scan started from the command line is running…" : "Scanning authorized scope…");
      return false;
    }
    setScanning(false);
    if (s.state === "done") setMsg(`Scan complete: ${s.meta?.host_count ?? 0} hosts, ${s.uplink?.rogue ?? 0} rogue.`);
    if (s.state === "failed") setMsg(`Scan failed: ${s.error ?? "unknown error"}`);
    return true;
  }

  function poll() {
    stopPolling();
    timer.current = setInterval(async () => {
      try {
        if (show(await api.scanStatus())) stopPolling();
      } catch {
        /* API briefly unreachable: keep polling */
      }
    }, 3000);
  }

  useEffect(() => {
    api.status().then(setHealth).catch(() => api.health().then(setHealth).catch(() => setHealth(null)));
    // a scan may already be running (started on another page or from the CLI)
    api.scanStatus().then((s: Scan) => { if (s.state === "running") { show(s); poll(); } }).catch(() => {});
    return stopPolling;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function runScan() {
    setScanning(true);
    setMsg("Starting scan…");
    try {
      const s = await api.runScan();
      if (!show(s)) poll();
    } catch (e: any) {
      setScanning(false);
      setMsg(`Scan failed: ${e.message}`);
    }
  }

  return (
    <div className="flex items-center justify-between border-b border-edge bg-panel/60 px-6 py-3 sticky top-0 z-10 backdrop-blur">
      <div>
        <h1 className="text-lg font-semibold">{title}</h1>
        {msg && <div className="text-xs text-muted">{msg}</div>}
      </div>
      <div className="flex items-center gap-3">
        <span className="text-xs text-muted flex items-center gap-1">
          {health?.cloud ? <Wifi size={14} className="text-low" /> : <WifiOff size={14} className="text-high" />}
          {health?.scope?.length ? health.scope.join(", ") : "no scope"}
        </span>
        <button className="btn" onClick={() => location.reload()}>
          <RefreshCw size={15} /> Refresh
        </button>
        <button className="btn btn-primary" onClick={runScan} disabled={scanning}>
          <Play size={15} /> {scanning ? "Scanning…" : "Run scan"}
        </button>
      </div>
    </div>
  );
}
