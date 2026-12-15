/**
 * Transparent risk classification.
 *
 * Design rules, enforced by tests in `server/tests/risk.test.ts`:
 *
 *  1. The result is a pure function of the findings, so the same evidence
 *     always yields the same level and the UI can show its work.
 *  2. No invented probabilities. Levels, not percentages.
 *  3. "No assessable signal" is `inconclusive`, never `low`. Absence of
 *     evidence must not read as evidence of absence.
 *  4. Every contributing finding id is returned so a report can cite what
 *     drove the outcome.
 */

import type { ConfidenceLevel, FindingSeverity, RiskLevel } from "./enums";
import { RISK_ORDER } from "./enums";

/** Deterministic weights. Higher severity contributes more to the band. */
export const SEVERITY_WEIGHT: Record<FindingSeverity, number> = {
  info: 0,
  low: 1,
  medium: 3,
  high: 7,
  critical: 12,
};

/** Band edges over the summed weight. */
export const RISK_THRESHOLDS = {
  low: 1,
  caution: 3,
  high: 7,
} as const;

/**
 * A finding as seen by the classifier. Deliberately narrow: the engine only
 * needs an id, a severity and a flag saying whether it is a real signal.
 */
export interface ClassifiableFinding {
  id?: string;
  severity: FindingSeverity;
  /**
   * False when the finding is context/advice rather than an actual risk
   * signal (e.g. "this domain was registered 3 days ago" when the value is
   * simply missing). Non-signal findings never raise the level.
   */
  isSignal: boolean;
}

export interface RiskAssessment {
  level: RiskLevel;
  /** Human-readable justification, safe to render directly. */
  rationale: string;
  /** Ids of the findings that raised the level. */
  contributingFindingIds: string[];
  /** Raw weighted score. Exposed for transparency/debugging, not as a "probability". */
  score: number;
}

export function classifyRisk(findings: readonly ClassifiableFinding[]): RiskAssessment {
  const signals = findings.filter((f) => f.isSignal);

  if (signals.length === 0) {
    return {
      level: "inconclusive",
      rationale:
        signals.length === 0 && findings.length > 0
          ? "No risk signal was detected, but this assessment relied only on passive indicators, so it is inconclusive rather than a clean result."
          : "No assessable indicators were produced for this input, so no risk level could be assigned.",
      contributingFindingIds: [],
      score: 0,
    };
  }

  let score = 0;
  const contributing: string[] = [];
  for (const finding of signals) {
    const weight = SEVERITY_WEIGHT[finding.severity];
    if (weight > 0) {
      score += weight;
      if (finding.id !== undefined) contributing.push(finding.id);
    }
  }

  let level: RiskLevel;
  if (score >= RISK_THRESHOLDS.high) level = "high";
  else if (score >= RISK_THRESHOLDS.caution) level = "caution";
  else if (score >= RISK_THRESHOLDS.low) level = "low";
  else level = "informational";

  const counts = countBySeverity(signals);
  const rationale =
    `${countedSummary(counts)} across ${signals.length} indicator${signals.length === 1 ? "" : "s"} ` +
    `produced a weighted score of ${score}, which falls in the "${label(level)}" band. ` +
    `This is a rule-based classification, not a calibrated probability.`;

  return { level, rationale, contributingFindingIds: contributing, score };
}

export function label(level: RiskLevel): string {
  switch (level) {
    case "informational":
      return "Informational";
    case "low":
      return "Low concern";
    case "caution":
      return "Needs caution";
    case "high":
      return "High concern";
    case "inconclusive":
      return "Inconclusive";
  }
}

function countBySeverity(findings: readonly ClassifiableFinding[]): Record<FindingSeverity, number> {
  const counts: Record<FindingSeverity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

function countedSummary(counts: Record<FindingSeverity, number>): string {
  const parts: string[] = [];
  if (counts.critical > 0) parts.push(`${counts.critical} critical`);
  if (counts.high > 0) parts.push(`${counts.high} high`);
  if (counts.medium > 0) parts.push(`${counts.medium} medium`);
  if (counts.low > 0) parts.push(`${counts.low} low`);
  if (counts.info > 0) parts.push(`${counts.info} informational`);
  return parts.length > 0 ? parts.join(", ") : "no weighted indicators";
}

/**
 * Confidence is a statement about evidence coverage, not truth.
 * Returns a qualitative level plus the caveat that the UI must show.
 */
export const CONFIDENCE_CAVEAT =
  "Confidence describes how much evidence the analysis gathered. It is not a probability that the verdict is correct.";

export function assessConfidence(options: {
  /** Number of distinct independent sources that were actually retrieved. */
  sourceCount: number;
  /** Number of provider calls that failed or were not configured. */
  failedProviderCount: number;
  /** True when the input could be checked at all. */
  assessable: boolean;
}): { level: ConfidenceLevel; caveat: string } {
  if (!options.assessable || (options.sourceCount === 0 && options.failedProviderCount === 0)) {
    return { level: "weak", caveat: CONFIDENCE_CAVEAT };
  }
  if (options.sourceCount >= 3 && options.failedProviderCount === 0) {
    return { level: "strong", caveat: CONFIDENCE_CAVEAT };
  }
  if (options.sourceCount >= 1) {
    return { level: "moderate", caveat: CONFIDENCE_CAVEAT };
  }
  return { level: "weak", caveat: CONFIDENCE_CAVEAT };
}

/** Highest risk level present, ignoring inconclusive. Used for dashboard rollups. */
export function maxRisk(levels: readonly RiskLevel[]): RiskLevel {
  let best: RiskLevel = "informational";
  for (const level of levels) {
    if (level === "inconclusive") continue;
    if (RISK_ORDER[level] > RISK_ORDER[best]) best = level;
  }
  return best;
}
