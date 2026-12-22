"use client";
// The scan status for every page: GET /scan/status every 3 s while a scan runs
// (every 15 s otherwise, so a scan started from the command line shows up too),
// and the actions "Run scan" (whole lab network) and "Scan this device" (one address).
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";

export type ScanEvent = { at: string; step: string | null; text: string; level: string };
export type Progress = {
  run: string; state: "running" | "done" | "failed"; scope: string;
  started_at: string; finished_at: string | null; error: string | null; scan_id: string | null;
  step: number; step_key: string | null; step_name: string | null; step_started_at: string | null;
  step_count: number; steps: { key: string; name: string }[]; tool: string;
  machine: string | null; machine_index: number; machine_count: number;
  totals: { machines: number; open_ports: number; findings: number; kev: number };
  events: ScanEvent[];
};
export type ScanStatus = {
  state: "idle" | "running" | "done" | "failed";
  by?: string; error?: string; busy?: boolean;
  meta?: { host_count?: number };
  progress?: Progress | null;
};

type Ctx = {
  status: ScanStatus | null;
  running: boolean;
  start: (targets?: string[]) => Promise<void>;   // no targets = every allowed address
  message: string;            // why "Run scan" did not start
  now: number;                // ticks every second while a scan runs
};
const ScanCtx = createContext<Ctx>({ status: null, running: false, start: async () => {}, message: "", now: 0 });
export const useScan = () => useContext(ScanCtx);

export function ScanProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<ScanStatus | null>(null);
  const [message, setMessage] = useState("");
  const [now, setNow] = useState(() => Date.now());
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const running = status?.state === "running";

  const poll = useCallback(async () => {
    if (timer.current) clearTimeout(timer.current);
    let next = 15000;
    try {
      const s: ScanStatus = await api.scanStatus();
      setStatus(s);
      if (s.state === "running") next = 3000;
    } catch {
      /* the engine is briefly not reachable: try again */
    }
    timer.current = setTimeout(poll, next);
  }, []);

  useEffect(() => {
    poll();
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [poll]);

  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [running]);

  const start = useCallback(async (targets?: string[]) => {
    setMessage("");
    try {
      const s: ScanStatus = await api.runScan(targets);
      setStatus((cur) => ({ ...s, progress: s.progress ?? cur?.progress ?? null }));
    } catch (e: any) {
      const m = String(e?.message || e);
      setMessage(
        m.startsWith("403") ? "Only an analyst or an admin can run a scan." :
        m.startsWith("409") ? "A scan is already running." :
        m.startsWith("400") ? `The scan was refused: ${m.slice(5)}` :
        /fetch|network/i.test(m) ? "The scanner is not reachable. Start Mini-SOAR with run.bat, then try again." :
        `The scan did not start: ${m}`);
    }
    setTimeout(poll, 800);
  }, [poll]);

  return <ScanCtx.Provider value={{ status, running, start, message, now }}>{children}</ScanCtx.Provider>;
}

// ---- how far the scan is ------------------------------------------------------------
// typical length of each step in seconds (the last real scan took about 12 minutes)
export const STEP_INFO: { key: string; name: string; typical: number; time: string; why: string }[] = [
  { key: "discover", name: "Find machines", typical: 15, time: "15 seconds",
    why: "The scanner asks every address on the lab network to answer. Only addresses on the allowed list are contacted." },
  { key: "ports", name: "Scan ports", typical: 20, time: "20 seconds",
    why: "Each open port is a door into the machine. Nmap reads which software stands behind it, and its version." },
  { key: "match", name: "Match and score", typical: 10, time: "10 seconds",
    why: "Each version is looked up in our offline CVE database. Then every finding gets a risk score; our ML model helps estimate how likely an attack is." },
  { key: "logins", name: "Try default logins", typical: 10, time: "10 seconds",
    why: "We try a short list of factory passwords, because many devices are never changed." },
  { key: "settings", name: "Check settings", typical: 600, time: "about 10 minutes",
    why: "Nuclei looks for weak set-ups, factory logins and open admin pages. It only looks; it does not attack." },
  { key: "sharing", name: "Check file sharing", typical: 60, time: "1 minute",
    why: "NetExec checks Windows-style file sharing (SMB), read only." },
  { key: "save", name: "Save results", typical: 10, time: "10 seconds",
    why: "Findings are saved to the online database, and an encrypted copy stays on this PC." },
];

/** 0-99 while running: an estimate from the step, the machine and the typical times */
export function percentDone(p: Progress | null | undefined, now: number): number {
  if (!p) return 0;
  if (p.state !== "running") return 100;
  const w = STEP_INFO.map((s) => s.typical);
  const perMachine = w.slice(1, 6).reduce((a, b) => a + b, 0);
  const total = w[0] + perMachine + w[6];
  const i = Math.max(0, (p.step || 1) - 1);
  const started = p.step_started_at ? Date.parse(p.step_started_at) : now;
  const frac = Math.min(0.95, Math.max(0, (now - started) / 1000 / w[i]));
  let done: number;
  if (i === 0) done = frac * w[0];
  else if (i === 6) done = w[0] + perMachine + frac * w[6];
  else {
    const within = w.slice(1, i).reduce((a, b) => a + b, 0) + frac * w[i];
    const count = Math.max(1, p.machine_count || 1);
    const index = Math.max(1, p.machine_index || 1);
    done = w[0] + ((index - 1) * perMachine + within) / count;
  }
  return Math.min(99, Math.floor((done / total) * 100));
}
