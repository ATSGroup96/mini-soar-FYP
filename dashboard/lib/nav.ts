// Navigation + page guide: one place that says what every page is for.
// FYP-1 build: only Discover + Assess (milestones 1-5, up to ML scoring). The
// page header shows the stage, a one-line purpose and "How this page works".
import type { LucideIcon } from "lucide-react";
import { LayoutDashboard, Server, ShieldAlert, Lock, Settings } from "lucide-react";

export type PageInfo = {
  href: string;
  label: string;
  icon: LucideIcon;
  purpose: string;          // one sentence under the title
  help?: string[];          // "How this page works" (short, plain steps)
  next?: { href: string; label: string };   // where the loop continues
};

export type Stage = { n: number; name: string; blurb: string; pages: PageInfo[] };

export const OVERVIEW: PageInfo = {
  href: "/dashboard", label: "Overview", icon: LayoutDashboard,
  purpose: "How exposed the lab is right now, and what needs your attention first.",
  help: [
    "The grade is the average host risk after the last scan (A is safe, F is critical).",
    "\"Needs attention\" lists what to look at first. Each one opens the page where you do it.",
    "The trend shows how the risk changes from scan to scan.",
  ],
  next: { href: "/assets", label: "See the devices found" },
};

export const STAGES: Stage[] = [
  {
    n: 1, name: "Discover", blurb: "What is on the network",
    pages: [
      {
        href: "/assets", label: "Assets", icon: Server,
        purpose: "Every device the scans found, its risk grade, and whether it is approved to be here.",
        help: [
          "A device seen for the first time is marked rogue until an admin presses Authorize.",
          "If a known IP comes back with a different MAC address, it becomes rogue again (possible spoofing).",
        ],
        next: { href: "/vulnerabilities", label: "Check their vulnerabilities" },
      },
    ],
  },
  {
    n: 2, name: "Assess", blurb: "What is wrong with it",
    pages: [
      {
        href: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert,
        purpose: "Every open finding: CVEs matched to the software found, and problems Nuclei and NetExec saw live.",
        help: [
          "Sorted by ML risk, which combines CVSS, the exploit model / EPSS, CISA KEV, default passwords and exposure.",
          "Unconfirmed means nmap could not pin the exact version: check the host before acting.",
          "Click a row to see why it got its score.",
          "Add a CVE to the watchlist to get an alert the moment a scan finds it.",
        ],
        next: { href: "/tls", label: "Check TLS certificates" },
      },
      {
        href: "/tls", label: "TLS certificates", icon: Lock,
        purpose: "Certificates found on encrypted services, and which ones are expired, self-signed or weak.",
        help: [
          "Checked on every scan for HTTPS, mail, LDAP and database ports.",
          "Red = expired, orange = expires within 30 days.",
        ],
      },
    ],
  },
];

export const SETTINGS: PageInfo = {
  href: "/settings", label: "Settings", icon: Settings,
  purpose: "Engine health, the network the engine may touch, users and 2FA.",
  help: [
    "Network scope limits every scan and fix. Only an admin with 2FA can change it.",
    "Set up 2FA here before changing the network scope.",
  ],
};

export const ALL_PAGES: PageInfo[] = [OVERVIEW, ...STAGES.flatMap((s) => s.pages), SETTINGS];

export function pageFor(path: string | null | undefined): { page: PageInfo; stage?: Stage } {
  const p = path || "/dashboard";
  for (const s of STAGES) {
    const hit = s.pages.find((x) => p === x.href || p.startsWith(x.href + "/"));
    if (hit) return { page: hit, stage: s };
  }
  if (p.startsWith("/settings")) return { page: SETTINGS };
  return { page: OVERVIEW };
}
