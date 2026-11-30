"use client";
import { createContext, useContext, useEffect, useState } from "react";
import type { Session } from "@supabase/supabase-js";
import { ShieldHalf, Radar, ShieldAlert, ListOrdered, Wrench, ScrollText, Lock } from "lucide-react";
import { getSupabase, supabaseConfigured } from "@/lib/supabaseClient";

const SessionCtx = createContext<Session | null>(null);
export const useSession = () => useContext(SessionCtx);

const LOOP = [
  { icon: Radar, name: "Discover", text: "Find every device and open service on the lab network." },
  { icon: ShieldAlert, name: "Assess", text: "Match software to CVEs and score the risk with EPSS, KEV and ML." },
  { icon: ListOrdered, name: "Prioritize", text: "Rank fixes by how much risk they remove from the whole network." },
  { icon: Wrench, name: "Fix", text: "Run approved fixes with 2FA, verify them and undo on failure." },
  { icon: ScrollText, name: "Prove", text: "Keep a tamper-evident audit trail and a PDF report." },
];

export default function AuthGate({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [ready, setReady] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const sb = getSupabase();
    if (!sb) { setReady(true); return; }
    sb.auth.getSession().then(({ data }) => { setSession(data.session); setReady(true); });
    const { data: sub } = sb.auth.onAuthStateChange((_e, s) => setSession(s));
    return () => sub.subscription.unsubscribe();
  }, []);

  // Without Supabase configured, render the app so the config notice is visible.
  if (!supabaseConfigured) return <>{children}</>;
  if (!ready) {
    return (
      <div className="min-h-screen flex items-center justify-center text-muted text-sm gap-2">
        <ShieldHalf size={18} className="text-accent" /> Loading Mini-SOAR…
      </div>
    );
  }

  if (!session) {
    async function login(e: React.FormEvent) {
      e.preventDefault();
      setBusy(true); setErr("");
      const sb = getSupabase();
      const { error } = await sb!.auth.signInWithPassword({ email, password });
      if (error) setErr(error.message);
      setBusy(false);
    }
    return (
      <div className="min-h-screen grid lg:grid-cols-[1.1fr_1fr]">
        <div className="hidden lg:flex flex-col justify-between bg-accent text-on-accent p-12">
          <div className="flex items-center gap-3">
            <span className="h-10 w-10 rounded-ctl bg-on-accent/15 flex items-center justify-center"><ShieldHalf size={22} /></span>
            <span className="font-display text-2xl font-semibold">Mini-SOAR</span>
          </div>
          <div>
            <h1 className="font-display text-[40px] leading-[1.1] font-semibold max-w-[16ch]">
              Find the weak spots in your lab and fix them safely.
            </h1>
            <ol className="mt-10 space-y-5 max-w-md">
              {LOOP.map(({ icon: Icon, name, text }) => (
                <li key={name} className="flex gap-4">
                  <span className="h-9 w-9 shrink-0 rounded-full border border-on-accent/30 flex items-center justify-center">
                    <Icon size={17} />
                  </span>
                  <div>
                    <div className="font-semibold">{name}</div>
                    <div className="text-sm text-on-accent/80 leading-relaxed">{text}</div>
                  </div>
                </li>
              ))}
            </ol>
          </div>
          <div className="flex items-center gap-2 text-sm text-on-accent/80">
            <Lock size={14} /> Works only inside the network you authorize.
          </div>
        </div>

        <div className="flex items-center justify-center p-6 sm:p-12">
          <form onSubmit={login} className="w-full max-w-sm">
            <div className="lg:hidden flex items-center gap-2 mb-8">
              <span className="h-9 w-9 rounded-ctl bg-accent text-on-accent flex items-center justify-center"><ShieldHalf size={20} /></span>
              <span className="font-display text-xl font-semibold">Mini-SOAR</span>
            </div>
            <h2 className="font-display text-3xl font-semibold">Sign in</h2>
            <p className="text-sm text-muted mt-1.5">Use the account your admin created for you.</p>

            <div className="mt-8 space-y-4">
              <div>
                <label className="label" htmlFor="email">Email</label>
                <input id="email" type="email" required autoComplete="username" value={email}
                  onChange={(e) => setEmail(e.target.value)} className="input w-full h-10" />
              </div>
              <div>
                <label className="label" htmlFor="password">Password</label>
                <input id="password" type="password" required autoComplete="current-password" value={password}
                  onChange={(e) => setPassword(e.target.value)} className="input w-full h-10" />
              </div>
              {err && (
                <div className="rounded-ctl border border-critical/30 bg-critical/10 px-3 py-2 text-sm text-critical" role="alert">
                  {err}
                </div>
              )}
              <button type="submit" className="btn btn-primary w-full h-10" disabled={busy}>
                {busy ? "Signing in…" : "Sign in"}
              </button>
            </div>
            <p className="hint mt-6">
              Accounts are created in Supabase (Authentication, Users). The first account becomes the admin.
            </p>
          </form>
        </div>
      </div>
    );
  }

  return <SessionCtx.Provider value={session}>{children}</SessionCtx.Provider>;
}
