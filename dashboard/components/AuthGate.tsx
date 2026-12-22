"use client";
// Sign-in. Without a session the sign-in page is shown; with one, the app.
import { createContext, useContext, useEffect, useState } from "react";
import type { Session } from "@supabase/supabase-js";
import { getSupabase, supabaseConfigured } from "@/lib/supabaseClient";

const SessionCtx = createContext<Session | null>(null);
export const useSession = () => useContext(SessionCtx);

// the picture beside the form: a port circle (the shape of the Overview page)
const PICTURE = [79, 79, 0, 35, 87.4, 78.2, 0, 75.5, 75.5, 40.8, 0, 0, 0, 0, 0, 79, 54, 41.4, 74.7, 68.7, 0, 54.3, 0, 65.5, 55.2];
const pictureColor = (r: number) => r >= 80 ? "#FF5A3C" : r >= 60 ? "#FFB02E" : r >= 40 ? "#FFF0A6" : r ? "#6FA5B8" : "#8FA8B2";

function Picture() {
  return (
    <svg viewBox="0 0 600 600" aria-hidden="true" style={{ display: "block", width: "100%", maxWidth: 440, margin: "0 auto" }}>
      <circle cx="300" cy="300" r="286" fill="#142831" />
      <g fill="none" stroke="#38535F">
        {[264, 220, 176, 132].map((r) => <circle key={r} cx="300" cy="300" r={r} />)}
      </g>
      {PICTURE.map((v, i) => {
        const a = (i / PICTURE.length) * Math.PI * 2;
        const e = v ? 88 + v * 2.2 : 97;
        return <line key={i} x1={300 + Math.sin(a) * 90} y1={300 - Math.cos(a) * 90} x2={300 + Math.sin(a) * e}
          y2={300 - Math.cos(a) * e} stroke={pictureColor(v)} strokeWidth="11" strokeLinecap="round" />;
      })}
      <circle cx="300" cy="300" r="82" fill="#35515E" />
      <path d="M262 268h76v46h-14v16h-48v-16h-14z" fill="#E9F0F2" />
      <path d="M280 270v14M290 270v14M300 270v14M310 270v14M320 270v14" stroke="#1C323D" strokeWidth="4" />
    </svg>
  );
}

function SignIn() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function login(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    const { error } = await getSupabase()!.auth.signInWithPassword({ email, password });
    if (error) setErr(/invalid/i.test(error.message) ? "The email or password is wrong." : error.message);
    setBusy(false);
  }

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexWrap: "wrap" }}>
      <section className="panel" style={{ flex: "1.3 1 520px", borderRadius: 0, border: 0, boxShadow: "none", padding: "36px clamp(20px, 4vw, 56px)",
        display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ font: "700 30px var(--cond)" }}>Mini-SOAR</div>
        <Picture />
        <h1 className="h1" style={{ fontSize: 38, maxWidth: "22ch" }}>Find the weak points of your network before an attacker does</h1>
        <p className="pm" style={{ margin: 0, maxWidth: "56ch", fontSize: 17 }}>
          It scans the lab network, matches the software with known weaknesses, and scores each risk from 0 to 100.
        </p>
      </section>
      <section style={{ flex: "1 1 380px", padding: "36px clamp(20px, 5vw, 80px)", display: "flex", flexDirection: "column", justifyContent: "center" }}>
        <form onSubmit={login} style={{ maxWidth: 420, width: "100%" }}>
          <h2 className="h2" style={{ fontSize: 34 }}>Sign in</h2>
          <p style={{ margin: "4px 0 22px" }}>Use the account your admin made for you.</p>
          <label className="lab" htmlFor="email">Email</label>
          <input id="email" className="field" type="email" required autoComplete="username" value={email}
            onChange={(e) => setEmail(e.target.value)} />
          <label className="lab" htmlFor="password" style={{ marginTop: 16 }}>Password</label>
          <input id="password" className="field" type="password" required autoComplete="current-password" value={password}
            onChange={(e) => setPassword(e.target.value)} />
          {err && <p role="alert" className="bad" style={{ marginTop: 16 }}><b>{err}</b></p>}
          <button type="submit" className="btn" style={{ width: "100%", marginTop: 22 }} disabled={busy}>
            {busy ? "Signing in" : "Sign in"}
          </button>
          <p className="mut" style={{ marginTop: 30, paddingTop: 14, borderTop: "1px solid var(--ln)", fontSize: 15 }}>
            New accounts are made in Supabase (Authentication, Users). The first account becomes the admin.
            Final year project, BS Computer Science, Iqra University. Supervisor: Prof Dr. Muhammad Naseem.
          </p>
        </form>
      </section>
    </div>
  );
}

export default function AuthGate({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    const sb = getSupabase();
    if (!sb) { setReady(true); return; }
    sb.auth.getSession().then(({ data }) => { setSession(data.session); setReady(true); });
    const { data: sub } = sb.auth.onAuthStateChange((_e, s) => setSession(s));
    return () => sub.subscription.unsubscribe();
  }, []);

  // without Supabase the app still opens, with a notice on every page
  if (!supabaseConfigured) return <>{children}</>;
  if (!ready) return <p style={{ padding: 40 }}>Loading Mini-SOAR</p>;
  if (!session) return <SignIn />;
  return <SessionCtx.Provider value={session}>{children}</SessionCtx.Provider>;
}
