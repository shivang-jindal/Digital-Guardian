/**
 * Semantic colour tokens.
 *
 * These are exposed as Tailwind colours that read CSS custom properties, so a
 * single value change in `index.css` retints the whole interface, and light and
 * dark resolve from one place instead of a `dark:` pair sprinkled per call site.
 *
 * The values are deliberately *the same hexes the interface already used* -
 * this layer names what was previously written inline 648 times. It is an alias,
 * not a new palette, so mixing a token with a literal that predates it cannot
 * produce a second, competing colour.
 *
 * `rgb(var(--x) / <alpha-value>)` rather than `var(--x)` is what keeps
 * `bg-ink/10` and friends working: without the placeholder Tailwind cannot
 * inject alpha and every opacity modifier silently stops applying.
 *
 * @type {import('tailwindcss').Config}
 */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Surfaces, from the canvas the page sits on to the panel you read on.
        page: "rgb(var(--page) / <alpha-value>)",
        surface: "rgb(var(--surface) / <alpha-value>)",
        // Sidebar and other chrome: deliberately a step away from both.
        chrome: "rgb(var(--chrome) / <alpha-value>)",
        sunk: "rgb(var(--sunk) / <alpha-value>)",

        // Structure. `line` is the everyday hairline, `rule` the one you want
        // to actually see - table separators, input borders, dividers.
        line: "rgb(var(--line) / <alpha-value>)",
        rule: "rgb(var(--rule) / <alpha-value>)",

        // Text, in reading order. Never jump more than two steps between
        // elements sitting next to each other or the hierarchy stops reading.
        ink: "rgb(var(--ink) / <alpha-value>)",
        "ink-2": "rgb(var(--ink-2) / <alpha-value>)",
        "ink-3": "rgb(var(--ink-3) / <alpha-value>)",
        "ink-4": "rgb(var(--ink-4) / <alpha-value>)",
        "ink-5": "rgb(var(--ink-5) / <alpha-value>)",

        // The single accent, split by role rather than by hue. `brand` is the
        // accent acting on a neutral ground - a link, an icon, a left rule -
        // and has to become light in dark mode to stay legible. `brand-fill`
        // is the accent as a solid block, and stays dark in both because white
        // text sits on it. Conflating the two is how accents go illegible.
        brand: "rgb(var(--brand) / <alpha-value>)",
        "brand-fill": "rgb(var(--brand-fill) / <alpha-value>)",
        "brand-fill-hover": "rgb(var(--brand-fill-hover) / <alpha-value>)",
        "brand-tint": "rgb(var(--brand-tint) / <alpha-value>)",
        "brand-tint-ink": "rgb(var(--brand-tint-ink) / <alpha-value>)",
        "brand-tint-line": "rgb(var(--brand-tint-line) / <alpha-value>)",

        // Outcome colours. Separate from the accent on purpose: green is the
        // product's identity, so it cannot also mean "passed".
        danger: "rgb(var(--danger) / <alpha-value>)",
        "danger-fill": "rgb(var(--danger-fill) / <alpha-value>)",
        "danger-fill-hover": "rgb(var(--danger-fill-hover) / <alpha-value>)",
        "danger-tint": "rgb(var(--danger-tint) / <alpha-value>)",
        "danger-tint-ink": "rgb(var(--danger-tint-ink) / <alpha-value>)",
        "danger-tint-line": "rgb(var(--danger-tint-line) / <alpha-value>)",

        warn: "rgb(var(--warn) / <alpha-value>)",
        "warn-tint": "rgb(var(--warn-tint) / <alpha-value>)",
        "warn-tint-ink": "rgb(var(--warn-tint-ink) / <alpha-value>)",
        "warn-tint-line": "rgb(var(--warn-tint-line) / <alpha-value>)",

        // The step between warning and danger, used by finding severity.
        high: "rgb(var(--high) / <alpha-value>)",
        "high-tint": "rgb(var(--high-tint) / <alpha-value>)",
        "high-tint-ink": "rgb(var(--high-tint-ink) / <alpha-value>)",
        "high-tint-line": "rgb(var(--high-tint-line) / <alpha-value>)",
      },
      fontFamily: {
        sans: [
          "Inter",
          "Segoe UI",
          "system-ui",
          "-apple-system",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
