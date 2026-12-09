/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // SOC console palette: near-black panels, one cool accent, status colours.
        ink: {
          950: "#07090d",
          900: "#0b0e14",
          850: "#10141c",
          800: "#151a24",
          700: "#1e2532",
          600: "#2a3343",
          500: "#3a4558",
        },
        accent: { DEFAULT: "#38bdf8", muted: "#0c4a6e" },
      },
      keyframes: {
        fadein: {
          from: { opacity: "0", transform: "translateY(-2px)" },
          to: { opacity: "1", transform: "none" },
        },
      },
      fontFamily: {
        // System fonts only: no web-font requests leave the machine.
        sans: [
          "Inter",
          "Segoe UI Variable",
          "Segoe UI",
          "system-ui",
          "-apple-system",
          "sans-serif",
        ],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
