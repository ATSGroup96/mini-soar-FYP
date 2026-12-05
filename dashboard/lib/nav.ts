// Navigation + page guide: one place that says what every page is for.
// The sidebar groups pages by the five stages of the Mini-SOAR loop, and the
// page header shows the stage, a one-line purpose and "How this page works".
import type { LucideIcon } from "lucide-react";
import {
  LayoutDashboard, Server, ShieldAlert, Network, Ticket, Wrench, ListOrdered,
  Lock, ScrollText, FileText, Settings,
} from "lucide-react";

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
    "\"Needs attention\" lists the jobs waiting for someone. Each one opens the page where you do it.",
    "The trend shows whether fixes are lowering the risk from scan to scan.",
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
          "Importance tells Patch Prioritization which hosts matter most.",
          "Test checks if the engine can log in and fix this host (nothing is changed).",
        ],
        next: { href: "/vulnerabilities", label: "Check their vulnerabilities" },
      },
      {
        href: "/topology", label: "Topology", icon: Network,
        purpose: "Hosts, the software running on them, and which parts depend on each other.",
        help: [
          "Each host is a square; its operating system and open services hang off it.",
          "Colour is the component's risk. Arrows show dependencies used by Patch Prioritization.",
          "Click any node to see its details. The graph redraws by itself after a scan.",
        ],
        next: { href: "/prioritization", label: "Rank the fixes" },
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
          "Sorted by ML risk, which combines CVSS, EPSS, CISA KEV, default passwords and exposure.",
          "Unconfirmed means nmap could not pin the exact version: check the host before acting.",
          "Click a row to see why it got its score.",
          "Add a CVE to the watchlist to get an alert and a ticket the moment a scan finds it.",
        ],
        next: { href: "/prioritization", label: "Decide what to fix first" },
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
  {
    n: 3, name: "Prioritize", blurb: "What to fix first",
    pages: [
      {
        href: "/prioritization", label: "Patch prioritization", icon: ListOrdered,
        purpose: "Which fix lowers the network's risk the most, tried on a model of the network before anything is changed.",
        help: [
          "Each component's risk (CRS) = how many things depend on it (CCS) × how vulnerable it is (CVS).",
          "Every possible fix is tried on a copy of the model; the list is sorted by how much risk it removes.",
          "Preview shows exactly what a fix would change. Nothing is executed on this page.",
          "Compare with the paper's baseline to see what our model adds.",
        ],
        next: { href: "/tickets", label: "Open the tickets" },
      },
    ],
  },
  {
    n: 4, name: "Fix", blurb: "Change the hosts safely",
    pages: [
      {
        href: "/tickets", label: "Tickets", icon: Ticket,
        purpose: "Work items opened automatically after each scan, each with a deadline and a suggested fix.",
        help: [
          "Pick a ticket and press Plan fix. The suggested playbook is filled in for you.",
          "Create dry-run only prepares the change and shows the commands. Nothing runs yet.",
          "An admin then approves it with a 2FA code on the Remediation page.",
          "Past the deadline (SLA) a ticket is escalated and an alert is sent.",
        ],
        next: { href: "/remediation", label: "Review planned fixes" },
      },
      {
        href: "/remediation", label: "Remediation", icon: Wrench,
        purpose: "Planned fixes waiting for approval, and the result of every fix that ran.",
        help: [
          "Review the exact commands and the Fix Impact Preview before approving.",
          "Approving needs an admin and a fresh 6-digit 2FA code (each code works once).",
          "After running, the engine checks the host. If the fix did not work it is undone automatically.",
          "A successful fix can still be rolled back with a 2FA code.",
        ],
        next: { href: "/audit", label: "See the audit trail" },
      },
    ],
  },
  {
    n: 5, name: "Prove", blurb: "Evidence of what happened",
    pages: [
      {
        href: "/audit", label: "Audit log", icon: ScrollText,
        purpose: "Every action by people and by the engine, chained with hashes so any edit or deletion shows.",
        help: [
          "Each entry contains the hash of the one before it. Changing or removing an entry breaks the chain.",
          "The check also compares with the cloud copy, so deleting the newest entries is caught too.",
          "Stored scan results are signed (HMAC) and checked here as well.",
        ],
        next: { href: "/reports", label: "Download the report" },
      },
      {
        href: "/reports", label: "Reports", icon: FileText,
        purpose: "A PDF assessment of the current state, ready to hand in or present.",
      },
    ],
  },
];

export const SETTINGS: PageInfo = {
  href: "/settings", label: "Settings", icon: Settings,
  purpose: "Engine health, the network the engine may touch, users, 2FA and alerts.",
  help: [
    "Network scope limits every scan and fix. Only an admin with 2FA can change it.",
    "Set up 2FA here before approving fixes.",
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
