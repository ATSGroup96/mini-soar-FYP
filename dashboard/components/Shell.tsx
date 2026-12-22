"use client";
// Page frame for every page: header (pages, alerts count, page help, night
// view, sign out, Run scan), the page, and the footer with the team names.
import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ThemeProvider, useTheme } from "@/lib/theme";
import { ScanProvider, useScan } from "@/lib/scan";
import { useTable } from "@/lib/useData";
import { getSupabase, supabaseConfigured } from "@/lib/supabaseClient";
import { HELP } from "@/lib/help";

const PAGES = [
  { href: "/dashboard", name: "Overview" },
  { href: "/assets", name: "Assets" },
  { href: "/vulnerabilities", name: "Vulnerabilities" },
  { href: "/alerts", name: "Alerts" },
  { href: "/settings", name: "Settings" },
];

function Header({ help, toggleHelp }: { help: boolean; toggleHelp: () => void }) {
  const path = usePathname() || "/dashboard";
  const { theme, toggle } = useTheme();
  const { running, start } = useScan();
  const alerts = useTable<{ read: boolean }>("notifications", { orderBy: "created_at", limit: 1000 });
  const unread = alerts.rows.filter((n) => !n.read).length;
  return (
    <header className="hdr">
      <Link href="/dashboard" className="logo">Mini-SOAR</Link>
      <nav aria-label="Pages" className="nav">
        {PAGES.map((p) => (
          <Link key={p.href} href={p.href} aria-current={path.startsWith(p.href) ? "page" : undefined}>
            {p.name === "Alerts" && unread ? `Alerts (${unread})` : p.name}
          </Link>
        ))}
      </nav>
      <div className="tools">
        {HELP[path] && <button type="button" className="lbtn" onClick={toggleHelp} aria-expanded={help}>Page help</button>}
        <button type="button" className="lbtn" onClick={toggle}>{theme === "dark" ? "Day view" : "Night view"}</button>
        {supabaseConfigured && (
          <button type="button" className="lbtn" onClick={() => getSupabase()?.auth.signOut()}>Sign out</button>
        )}
      </div>
      <button type="button" className="btn" onClick={start} disabled={running}>
        {running ? "Scanning" : "Run scan"}
      </button>
    </header>
  );
}

function Frame({ children }: { children: React.ReactNode }) {
  const path = usePathname() || "/dashboard";
  const [helpOn, setHelpOn] = useState(false);
  const { message } = useScan();
  const items = HELP[path];
  return (
    <div className="page">
      <a href="#main" className="sr">Skip to the page</a>
      <Header help={helpOn} toggleHelp={() => setHelpOn(!helpOn)} />
      {helpOn && items && (
        <section aria-label="Page help" className="help">
          <dl>{items.map(([a, b]) => <div key={a}><dt>{a}</dt> <dd>{b}</dd></div>)}</dl>
        </section>
      )}
      {message && <p role="alert" className="bad"><b>{message}</b></p>}
      {!supabaseConfigured && (
        <p className="msg">
          The dashboard is not connected to the database yet. Set NEXT_PUBLIC_SUPABASE_URL and
          NEXT_PUBLIC_SUPABASE_ANON_KEY in .env, load supabase/schema.sql, then run a scan.
        </p>
      )}
      <main id="main">{children}</main>
      <footer className="foot">
        Final year project, BS Computer Science, Iqra University. Muhammad Abdullah Jafri, Muhammad Taha
        Yousuf and Muhammad Shaheer Khan. Supervisor: Prof Dr. Muhammad Naseem.
      </footer>
    </div>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  return (
    <ThemeProvider>
      <ScanProvider>
        <Frame>{children}</Frame>
      </ScanProvider>
    </ThemeProvider>
  );
}
