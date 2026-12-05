"use client";
// Page frame: sidebar (a drawer on phones) + the page. Shared by every page via app/layout.tsx.
import { createContext, useContext, useState } from "react";
import Sidebar from "@/components/Sidebar";
import { ThemeProvider } from "@/lib/theme";

const ShellCtx = createContext<{ openNav: () => void }>({ openNav: () => {} });
export const useShell = () => useContext(ShellCtx);

export default function AppShell({ children }: { children: React.ReactNode }) {
  const [navOpen, setNavOpen] = useState(false);
  return (
    <ThemeProvider>
      <ShellCtx.Provider value={{ openNav: () => setNavOpen(true) }}>
        <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 btn">
          Skip to content
        </a>
        <div className="flex min-h-screen">
          <Sidebar open={navOpen} onClose={() => setNavOpen(false)} />
          <main id="main" className="flex-1 min-w-0">{children}</main>
        </div>
      </ShellCtx.Provider>
    </ThemeProvider>
  );
}
