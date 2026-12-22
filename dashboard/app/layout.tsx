import type { Metadata, Viewport } from "next";
import "./globals.css";
import AuthGate from "@/components/AuthGate";
import Shell from "@/components/Shell";
import { THEME_BOOT } from "@/lib/theme";

// Fonts (Barlow, Barlow Semi Condensed) are saved in public/fonts and loaded in
// globals.css, so the dashboard looks the same offline in the lab.

export const metadata: Metadata = {
  title: "Mini-SOAR",
  description: "Network vulnerability scanner with ML risk scoring (lab only)",
  manifest: "/manifest.json",
};

export const viewport: Viewport = {
  themeColor: "#1C323D",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
      </head>
      <body>
        <AuthGate>
          <Shell>{children}</Shell>
        </AuthGate>
      </body>
    </html>
  );
}
