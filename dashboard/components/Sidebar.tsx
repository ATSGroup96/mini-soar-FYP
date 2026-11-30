"use client";
// Navigation, grouped by the five stages of the Mini-SOAR loop:
// Discover -> Assess -> Prioritize -> Fix -> Prove. On phones it is a drawer.
import Link from "next/link";
import { usePathname } from "next/navigation";
import { getSupabase } from "@/lib/supabaseClient";
import { useSession } from "@/components/AuthGate";
import { OVERVIEW, SETTINGS, STAGES, pageFor, type PageInfo } from "@/lib/nav";
import { LogOut, X, ShieldHalf } from "lucide-react";

function NavLink({ p, active, onClick }: { p: PageInfo; active: boolean; onClick?: () => void }) {
  const Icon = p.icon;
  return (
    <Link
      href={p.href}
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={`flex items-center gap-2.5 h-9 px-2.5 rounded-ctl text-sm transition-colors ${
        active
          ? "bg-accent text-on-accent font-semibold shadow-sm"
          : "text-ink/80 hover:text-ink hover:bg-panel2"
      }`}
    >
      <Icon size={16} className={active ? "" : "text-muted"} />
      {p.label}
    </Link>
  );
}

export default function Sidebar({ open = false, onClose }: { open?: boolean; onClose?: () => void }) {
  const path = usePathname();
  const session = useSession();
  const current = pageFor(path);
  const isActive = (p: PageInfo) => current.page.href === p.href;

  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-ink/40 md:hidden" onClick={onClose} aria-hidden />}
      <aside
        className={`fixed md:sticky top-0 z-40 h-screen w-[260px] shrink-0 border-r border-edge bg-panel flex flex-col
                    transition-transform md:translate-x-0 ${open ? "translate-x-0 shadow-raise" : "-translate-x-full"}`}
        aria-label="Main navigation"
      >
        <div className="flex items-center gap-3 px-5 h-[68px] border-b border-edge shrink-0">
          <span className="h-9 w-9 rounded-ctl bg-accent text-on-accent flex items-center justify-center">
            <ShieldHalf size={20} />
          </span>
          <div className="min-w-0">
            <div className="font-display text-lg font-semibold leading-none tracking-tight">Mini-SOAR</div>
            <div className="text-xs text-muted mt-1 leading-none">Vulnerability management</div>
          </div>
          <button className="btn btn-ghost btn-sm ml-auto md:hidden" onClick={onClose} aria-label="Close menu">
            <X size={16} />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4">
          <NavLink p={OVERVIEW} active={isActive(OVERVIEW)} onClick={onClose} />

          <div className="mt-5 mb-2 px-2.5 text-xs font-medium text-muted">The security loop</div>
          <ol className="relative">
            {/* the rail that ties the five stages together */}
            <span className="absolute left-[19px] top-3 bottom-3 w-px bg-edge" aria-hidden />
            {STAGES.map((s) => {
              const here = current.stage?.n === s.n;
              return (
                <li key={s.n} className="relative pb-3 last:pb-0">
                  <div className="flex items-start gap-2.5 px-2.5 py-1">
                    <span
                      className={`relative z-10 mt-px h-[18px] w-[18px] shrink-0 rounded-full text-[11px] font-bold flex items-center justify-center border ${
                        here ? "bg-accent text-on-accent border-accent" : "bg-panel text-muted border-edge"
                      }`}
                    >
                      {s.n}
                    </span>
                    <div className="min-w-0 leading-tight">
                      <div className={`text-[13px] font-semibold ${here ? "text-ink" : "text-ink/80"}`}>{s.name}</div>
                      <div className="text-xs text-muted truncate">{s.blurb}</div>
                    </div>
                  </div>
                  <div className="ml-7 mt-0.5 space-y-0.5">
                    {s.pages.map((p) => (
                      <NavLink key={p.href} p={p} active={isActive(p)} onClick={onClose} />
                    ))}
                  </div>
                </li>
              );
            })}
          </ol>

          <div className="mt-5 pt-4 border-t border-edge">
            <NavLink p={SETTINGS} active={isActive(SETTINGS)} onClick={onClose} />
          </div>
        </nav>

        <div className="shrink-0 border-t border-edge px-4 py-3">
          {session && (
            <div className="flex items-center gap-2">
              <span className="h-8 w-8 rounded-full bg-panel2 border border-edge flex items-center justify-center text-xs font-semibold uppercase">
                {(session.user.email || "?").slice(0, 2)}
              </span>
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium truncate" title={session.user.email || ""}>{session.user.email}</div>
                <div className="text-xs text-muted">Signed in</div>
              </div>
              <button className="btn btn-ghost btn-sm" onClick={() => getSupabase()?.auth.signOut()} title="Sign out">
                <LogOut size={15} /><span className="sr-only">Sign out</span>
              </button>
            </div>
          )}
          <p className="text-xs text-muted mt-2 leading-relaxed">
            Lab only: scans and fixes are limited to the authorized network scope.
          </p>
        </div>
      </aside>
    </>
  );
}
