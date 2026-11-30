"use client";
// Day / Night theme. The choice is kept in this browser (localStorage) and set
// on <html data-theme> before the first paint (script in app/layout.tsx).
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

export type Theme = "light" | "dark";
const KEY = "ms-theme";

const Ctx = createContext<{ theme: Theme; toggle: () => void }>({ theme: "light", toggle: () => {} });

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>("light");

  useEffect(() => {
    const t = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
    setTheme(t);
  }, []);

  const toggle = useCallback(() => {
    setTheme((cur) => {
      const next: Theme = cur === "dark" ? "light" : "dark";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem(KEY, next); } catch { /* private mode: not remembered */ }
      return next;
    });
  }, []);

  return <Ctx.Provider value={{ theme, toggle }}>{children}</Ctx.Provider>;
}

export const useTheme = () => useContext(Ctx);

// Inline script for <head>: applies the saved theme before React loads (no flash).
export const THEME_BOOT = `try{var t=localStorage.getItem("${KEY}");if(t==="dark"||t==="light")document.documentElement.dataset.theme=t;}catch(e){}`;

const TOKENS = ["base", "panel", "panel2", "edge", "ink", "muted", "accent", "critical", "high", "medium", "low", "info"] as const;
export type Colors = Record<(typeof TOKENS)[number], string>;

// Real colour values for charts and the topology graph (they cannot use CSS classes).
export function useColors(): Colors {
  const { theme } = useTheme();
  const [c, setC] = useState<Colors | null>(null);
  useEffect(() => {
    const s = getComputedStyle(document.documentElement);
    const out = {} as Colors;
    for (const t of TOKENS) out[t] = `rgb(${s.getPropertyValue(`--c-${t}`).trim().split(/\s+/).join(",")})`;
    setC(out);
  }, [theme]);
  return useMemo(() => c || {
    base: "#ECF0F4", panel: "#FFFFFF", panel2: "#F4F6F9", edge: "#D3DAE3", ink: "#111B27",
    muted: "#4B5A6B", accent: "#3F3FCF", critical: "#B42318", high: "#B54708", medium: "#8A6100",
    low: "#137333", info: "#0B63A6",
  }, [c]);
}
