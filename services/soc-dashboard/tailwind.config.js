/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        base: {
          950: "#090c11",
          900: "#0d1117",
          850: "#111722",
          800: "#161d2b",
          700: "#1f2937",
          600: "#2a3644",
          500: "#3d4a5c",
          400: "#64748b",
          300: "#94a3b8",
          200: "#cbd5e1",
          100: "#e7edf5",
        },
        accent: {
          500: "#4d8fc4",
          400: "#6ea8d8",
          300: "#8ec2ea",
        },
        severity: {
          critical: "#e0475c",
          high: "#e2823a",
          medium: "#d6b23c",
          low: "#4d8fc4",
          info: "#64748b",
        },
      },
      fontFamily: {
        sans: ["-apple-system", "BlinkMacSystemFont", "Segoe UI", "Helvetica", "Arial", "sans-serif"],
        mono: ["ui-monospace", "SF Mono", "Cascadia Mono", "Menlo", "Consolas", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 2px rgba(0,0,0,0.4), 0 0 0 1px rgba(255,255,255,0.04)",
      },
    },
  },
  plugins: [],
};
