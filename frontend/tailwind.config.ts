import type { Config } from "tailwindcss";

export default {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#080D18", panel: "#0E1526", raised: "#141C30", line: "#1F2A42",
        ink: "#E7ECF6", muted: "#8A96AE", faint: "#5B6781",
        cyan: { DEFAULT: "#37D0E6", dim: "#0E3A45" }, crit: "#F0506E", warn: "#F5A524", violet: "#8E7CF8", ok: "#3DD6A0",
      },
      fontFamily: { sans: ['"Segoe UI"', "Inter", "ui-sans-serif", "system-ui", "-apple-system", "Roboto", "sans-serif"] },
    },
  },
  plugins: [],
} satisfies Config;
