/**
 * Risk presentation.
 *
 * COLOUR IS NEVER THE ONLY SIGNAL.
 *
 * Every risk chip pairs its colour with a distinct glyph and a written label,
 * because roughly one in twelve men has some form of colour vision deficiency
 * and a security tool that relies on hue alone fails them at the exact moment
 * they need it most.
 *
 * Each level carries a light and a dark pair rather than one background that is
 * simply inverted. The pale mint and cream fills that read as calm on paper are
 * a glaring white sticker on a near-black surface, so the dark half uses the
 * deep end of the same hue with a light foreground - the meaning survives, the
 * glare does not.
 */

import type { RiskLevel } from "@nalorel/shared";

interface RiskStyle {
  label: string;
  /** Shown inside the chip - distinguishable without colour. */
  glyph: string;
  chip: string;
  description: string;
}

const STYLES: Record<RiskLevel, RiskStyle> = {
  informational: {
    label: "Informational",
    glyph: "i",
    chip: "border-rule bg-surface text-ink-3 dark:bg-sunk dark:text-ink-3",
    description: "Nothing concerning was found. This does not guarantee the subject is safe.",
  },
  low: {
    label: "Low concern",
    glyph: "L",
    chip: "border-brand-tint-line bg-brand-tint text-brand-tint-ink",
    description: "A small number of minor indicators. Worth knowing, not urgent.",
  },
  caution: {
    label: "Needs caution",
    glyph: "!",
    chip: "border-warn-tint-line bg-warn-tint text-warn-tint-ink",
    description: "Something worth being careful about. Read the findings before continuing.",
  },
  high: {
    label: "High concern",
    glyph: "!!",
    chip: "border-danger-tint-line bg-danger-tint text-danger-tint-ink",
    description:
      "Strong indicators of a real risk. Treat this as unsafe until you have checked it yourself.",
  },
  inconclusive: {
    label: "Inconclusive",
    glyph: "?",
    chip: "border-dashed border-rule bg-surface text-ink-3 dark:bg-sunk dark:text-ink-3",
    description:
      "The checks that could run did not produce a verdict. This is not the same as 'no problem found'.",
  },
};

export function riskStyle(level: RiskLevel | null | undefined): RiskStyle {
  return STYLES[level ?? "inconclusive"] ?? STYLES.inconclusive;
}

export function RiskBadge({
  level,
  label,
}: {
  level: RiskLevel | null | undefined;
  label?: string | null;
}) {
  const style = riskStyle(level);
  return (
    <span
      className={`inline-flex items-center gap-1.5 border px-2 py-[3px] text-[11px] font-semibold uppercase tracking-wide ${style.chip}`}
    >
      {/* The glyph is what carries the distinction when colour is unavailable. */}
      <span aria-hidden="true" className="font-bold">
        {style.glyph}
      </span>
      {label ?? style.label}
    </span>
  );
}

/**
 * Finding severity.
 *
 * A separate scale from risk level: this describes one finding, where
 * `RiskBadge` describes the verdict for the whole analysis. `medium` sits on
 * amber and `high` on orange so the two adjacent steps stay distinguishable
 * rather than both being "orange-ish".
 */
export function SeverityBadge({ severity }: { severity: string }) {
  const tone: Record<string, string> = {
    info: "border-rule bg-surface text-ink-3 dark:bg-sunk",
    low: "border-brand-tint-line bg-brand-tint text-brand-tint-ink",
    medium: "border-warn-tint-line bg-warn-tint text-warn-tint-ink",
    high: "border-orange-300 bg-orange-50 text-orange-800 dark:border-orange-800 dark:bg-orange-950 dark:text-orange-300",
    critical: "border-danger-tint-line bg-danger-tint text-danger-tint-ink",
  };
  return (
    <span
      className={`inline-flex items-center border px-1.5 py-[1px] text-[10px] font-bold uppercase tracking-wider ${
        tone[severity] ?? tone.info
      }`}
    >
      {severity}
    </span>
  );
}
