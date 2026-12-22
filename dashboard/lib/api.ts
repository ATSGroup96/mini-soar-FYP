// Calls to the FastAPI gateway for ACTIONS (start a scan, scan progress, approve a
// device, mark alerts read, audit check, PDF report). Plain data (machines,
// findings, alerts) is read straight from Supabase (lib/supabaseClient.ts).
// "auto" (or empty) = the API runs on the same machine as the dashboard, port 8000.
// Then nothing needs rebuilding when the engine gets a new IP on a new network.
//
// Every call carries the signed-in user's Supabase access token
// ("Authorization: Bearer ..."). The API takes the user's identity and role from
// that token, never from the request body.
import { getSupabase } from "./supabaseClient";

const ENV_API = process.env.NEXT_PUBLIC_API_URL || "auto";
const API =
  ENV_API !== "auto"
    ? ENV_API
    : typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8000`
      : "http://localhost:8000";

async function authHeader(): Promise<Record<string, string>> {
  const sb = getSupabase();
  if (!sb) return {};
  const { data } = await sb.auth.getSession();
  const token = data.session?.access_token;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function send(path: string, opts: RequestInit = {}) {
  const res = await fetch(`${API}${path}`, {
    ...opts,
    headers: {
      "Content-Type": "application/json",
      ...(await authHeader()),
      ...((opts.headers as Record<string, string>) || {}),
    },
  });
  if (!res.ok) {
    const txt = await res.text().catch(() => "");
    let detail = txt;
    try { detail = JSON.parse(txt).detail ?? txt; } catch { /* plain text */ }
    throw new Error(`${res.status}: ${detail || res.statusText}`);
  }
  return res;
}

async function call(path: string, opts: RequestInit = {}) {
  return (await send(path, opts)).json();
}

const post = (path: string, body: unknown) =>
  call(path, { method: "POST", body: JSON.stringify(body) });

export const api = {
  health: () => call("/health"),
  status: () => call("/status"),
  scanStatus: () => call("/scan/status"),
  getScope: () => call("/scope"),
  alertsRead: (body: { ids?: string[]; all?: boolean; read?: boolean }) =>
    post("/notifications/read", body),
  authorizeAsset: (ip: string, authorized = true, note = "") =>
    post("/assets/authorize", { ip, authorized, note }),
  runScan: (targets?: string[], full_ports = false) => post("/scan", { targets, full_ports }),
  verifyAudit: () => call("/audit/verify"),

  // the report needs the login too, so it is fetched and saved as a file
  downloadReport: async () => {
    const res = await send("/report/latest.pdf");
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = "mini-soar-report.pdf";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  },
};
