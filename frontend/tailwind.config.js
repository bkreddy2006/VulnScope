/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      colors: {
        canvas: "#0a0e14",
        surface: "#11161f",
        elevated: "#171e2a",
        border: "#222b3a",
        accent: {
          DEFAULT: "#0ea5e9",
          hover: "#38bdf8",
          muted: "rgba(14, 165, 233, 0.12)",
        },
        severity: {
          critical: "#ef4444",
          high: "#f97316",
          medium: "#f59e0b",
          low: "#38bdf8",
          info: "#94a3b8",
        },
      },
    },
  },
  plugins: [],
};
