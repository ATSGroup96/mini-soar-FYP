"use client";
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Play, RefreshCw, Wifi, WifiOff, Menu, Sun, Moon, HelpCircle, ChevronDown, ArrowRight } from "lucide-react";
import { api } from "@/lib/api";
import { pageFor, STAGES } from "@/lib/nav";
import { useTheme } from "@/lib/theme";
import { useShell } from "@/components/AppShell";

type Scan = {
  state?: "idle" | "running" | "done" | "failed";
  meta?: { host_count?: number };
  uplink?: { rogue?: number };
  error?: string;
  by?: string;
};

// Page header: where you are in the loop, what this page is for, and the scan
// button. A scan runs in the background on the engine (POST /scan returns at
// once); the header polls GET /scan/status every 3 s until it is finished.
export default function Topbar({ title }: { title: string }) {
  const [scanning, setScanning] = useState(false);
  const [health, setHealth] = useState<{ authorized?: boolean; scope?: string[]; cloud?: boolean } | null>(null);
  const [msg, setMsg] = useState("");
  const [msgTone, setMsgTone] = useState<"info" | "ok" | "bad">("info");
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  const path = usePathname();
  const { page, stage } = pageFor(path);
  const { theme, toggle } = useTheme();
  const { openNav } = useShell();
  const helpKey = `ms-help:${page.href}`;
  const [helpOpen, setHelpOpen] = useState(false);

  useEffect(() => {
    // the guide is open the first time a page is visited, then it remembers
    try { setHelpOpen(localStorage.getItem(helpKey) !== "closed"); } catch { setHelpOpen(true); }
  }, [helpKey]);

  function toggleHelp() {
    const next = !helpOpen;
    setHelpOpen(next);
    try { localStorage.setItem(helpKey, next ? "open" : "closed"); } catch { /* not remembered */ }
  }

  function stopPolling() {
    if (timer.current) clearInterval(timer.current);
    timer.current = null;
  }

  function show(s: Scan) {
    if (s.state === "running") {
      setScanning(true);
      setMsgTone("info");
      setMsg(s.by === "cli" ? "A scan started from the command line is running…" : "Scanning the authorized scope… you can keep working.");
      return false;
    }
    setScanning(false);
    if (s.state === "done") { setMsgTone("ok"); setMsg(`Scan complete: ${s.meta?.host_count ?? 0} hosts, ${s.uplink?.rogue ?? 0} rogue.`); }
    if (s.state === "failed") { setMsgTone("bad"); setMsg(`Scan failed: ${s.error ?? "unknown error"}`); }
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
    setMsgTone("info");
    setMsg("Starting scan…");
    try {
      const s = await api.runScan();
      if (!show(s)) poll();
    } catch (e: any) {
      setScanning(false);
      setMsgTone("bad");
      setMsg(`Scan failed: ${e.message}`);
    }
  }

  const msgCls = msgTone === "ok" ? "text-low" : msgTone === "bad" ? "text-critical" : "text-muted";

  return (
    <>
      <header className="sticky top-0 z-20 border-b border-edge bg-panel/95 backdrop-blur supports-[backdrop-filter]:bg-panel/85">
        <div className="flex items-center gap-3 px-4 sm:px-6 min-h-[68px] py-2">
          <button className="btn btn-sm md:hidden" onClick={openNav} aria-label="Open menu">
            <Menu size={16} />
          </button>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 text-xs text-muted">
              {stage ? (
                <span>Step {stage.n} of {STAGES.length}: <span className="font-semibold text-ink/80">{stage.name}</span></span>
              ) : (
                <span>Mini-SOAR</span>
              )}
            </div>
            <h1 className="font-display text-[26px] font-semibold leading-tight tracking-tight truncate">{title}</h1>
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`hidden lg:inline-flex items-center gap-1.5 h-9 px-3 rounded-ctl border text-xs font-medium ${
                health?.cloud ? "border-edge text-ink bg-panel2" : "border-high/40 text-high bg-high/10"
              }`}
              title={health?.cloud ? "Connected to the cloud database. Scope the engine may scan:" : "Cloud database not reachable"}
            >
              {health?.cloud ? <Wifi size={14} className="text-low" /> : <WifiOff size={14} />}
              <span className="text-muted">Scope</span>
              <span className="ident text-xs">{health?.scope?.length ? health.scope.join(", ") : "none"}</span>
            </span>
            <button className="btn btn-sm" onClick={toggle} title={theme === "dark" ? "Switch to Day theme" : "Switch to Night theme"}>
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              <span className="sr-only">Toggle theme</span>
            </button>
            <button className="btn btn-sm hidden sm:inline-flex" onClick={() => location.reload()} title="Reload this page">
              <RefreshCw size={15} /> <span className="hidden xl:inline">Refresh</span>
            </button>
            <button className="btn btn-primary" onClick={runScan} disabled={scanning}
              title="Scan every host in the authorized scope (runs in the background)">
              <Play size={15} /> {scanning ? "Scanning…" : "Run scan"}
            </button>
          </div>
        </div>
        {scanning && (
          <div className="h-0.5 w-full overflow-hidden bg-accent/15" role="progressbar" aria-label="Scan running">
            <div className="h-full w-1/3 bg-accent animate-scan" />
          </div>
        )}
      </header>

      <div className="px-4 sm:px-6 pt-5">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="text-[15px] text-ink/85 max-w-[78ch]">{page.purpose}</p>
          {page.help && (
            <button className="btn btn-ghost btn-sm" onClick={toggleHelp} aria-expanded={helpOpen}>
              <HelpCircle size={15} /> How this page works
              <ChevronDown size={14} className={`transition-transform ${helpOpen ? "rotate-180" : ""}`} />
            </button>
          )}
        </div>
        {msg && <div className={`mt-2 text-sm font-medium ${msgCls}`} role="status">{msg}</div>}
        {helpOpen && page.help && (
          <div className="mt-3 rounded-card border border-accent/25 bg-accent/[0.05] px-5 py-4">
            <ol className="grid gap-2 md:grid-cols-2 text-sm">
              {page.help.map((h, i) => (
                <li key={i} className="flex gap-2.5">
                  <span className="mt-[9px] h-1.5 w-1.5 shrink-0 rounded-full bg-accent" aria-hidden />
                  <span className="text-ink/90 leading-relaxed">{h}</span>
                </li>
              ))}
            </ol>
            {page.next && (
              <Link href={page.next.href} className="mt-3 inline-flex items-center gap-1.5 text-sm font-semibold text-accent-ink hover:underline">
                Next: {page.next.label} <ArrowRight size={14} />
              </Link>
            )}
          </div>
        )}
      </div>
    </>
  );
}
