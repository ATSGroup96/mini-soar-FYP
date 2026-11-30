import type { Config } from "tailwindcss";

// Colours are CSS variables (app/globals.css) so one class works in both the
// light "Day" theme (default, readable on a projector) and the dark "Night" theme.
// The names are the ones the pages already use (bg-panel, text-muted, text-critical …).
const v = (name: string) => `rgb(var(--c-${name}) / <alpha-value>)`;

const config: Config = {
  darkMode: ["class", '[data-theme="dark"]'],
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        base: v("base"),          // page background
        panel: v("panel"),        // cards, sidebar
        panel2: v("panel2"),      // table headers, inputs, quiet fills
        edge: v("edge"),          // borders
        ink: v("ink"),            // main text
        muted: v("muted"),        // secondary text (AA contrast on panel)
        accent: v("accent"),      // actions and links
        "accent-ink": v("accent-ink"),
        "on-accent": v("on-accent"),
        critical: v("critical"),
        high: v("high"),
        medium: v("medium"),
        low: v("low"),
        info: v("info"),
      },
      fontFamily: {
        // installed fonts only, so the dashboard also builds and looks right offline
        sans: ["Segoe UI Variable Text", "Segoe UI", "system-ui", "-apple-system", "Roboto", "sans-serif"],
        display: ["Bahnschrift SemiCondensed", "Bahnschrift", "Segoe UI Variable Display", "Segoe UI", "system-ui", "sans-serif"],
        mono: ["Cascadia Mono", "Consolas", "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
      borderRadius: {
        card: "10px",
        ctl: "8px",
      },
      boxShadow: {
        raise: "0 1px 0 rgb(var(--c-edge) / 0.6), 0 12px 32px -16px rgb(var(--c-shadow) / 0.35)",
      },
      keyframes: {
        scan: { "0%": { transform: "translateX(-100%)" }, "100%": { transform: "translateX(320%)" } },
      },
      animation: {
        scan: "scan 1.6s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};
export default config;
