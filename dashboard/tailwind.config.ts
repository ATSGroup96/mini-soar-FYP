import type { Config } from "tailwindcss";

// Tailwind is used only for its base reset ("preflight"). The design itself
// (colours, fonts, day and night view) is plain CSS in app/globals.css.
const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: { extend: {} },
  plugins: [],
};
export default config;
