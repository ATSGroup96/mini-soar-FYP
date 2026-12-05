import type { Metadata, Viewport } from "next";
import "./globals.css";
import AppShell from "@/components/AppShell";
import AuthGate from "@/components/AuthGate";
import { THEME_BOOT } from "@/lib/theme";

// Fonts are the ones Windows already has (no download, so the build also works
// offline in the lab): Segoe UI for reading, Bahnschrift (a narrow DIN face) for
// titles and big numbers, Cascadia Mono / Consolas only for identifiers
// (IPs, CVE ids, hashes, commands). See tailwind.config.ts and globals.css.

export const metadata: Metadata = {
  title: "Mini-SOAR · CAASM Platform",
  description: "Network Vulnerability Management & Auto-Remediation (lab-only)",
  manifest: "/manifest.json",
};

export const viewport: Viewport = {
  themeColor: "#3F3FCF",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
      </head>
      <body className="min-h-screen bg-base text-ink">
        <AuthGate>
          <AppShell>{children}</AppShell>
        </AuthGate>
      </body>
    </html>
  );
}
