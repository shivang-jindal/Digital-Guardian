/**
 * Risk scoring. Commercial engines combine many weak signals into one verdict;
 * we do the same, but a score is explicitly an *explanation aid*, not proof.
 *
 * Only an exact signature match can produce the "malicious" verdict. Heuristic
 * signals accumulate into "review" / "high-risk review" bands. The score and
 * the contributing rules are always shown so the user can disagree.
 */

import type { Detection, DetectionSeverity } from "./engine.js";

export type RiskVerdict = "malicious" | "high-risk-review" | "review" | "low" | "no-signals";

export interface RiskAssessment {
  score: number;
  verdict: RiskVerdict;
  contributors: { rule: string; points: number; severity: DetectionSeverity }[];
  summary: string;
}

const POINTS: Record<DetectionSeverity, number> = {
  malicious: 100,
  suspicious: 22,
  info: 5,
};

export function assessRisk(detections: Detection[]): RiskAssessment {
  if (detections.length === 0) {
    return { score: 0, verdict: "no-signals", contributors: [], summary: "No engine rule matched this item." };
  }
  const contributors = detections.map((d) => ({ rule: d.rule, points: POINTS[d.severity], severity: d.severity }));
  // Diminishing returns for many weak signals: five info rules are not proof.
  const raw = contributors.reduce((sum, c) => sum + c.points, 0);
  const suspiciousCount = contributors.filter((c) => c.severity === "suspicious").length;
  const infoCount = contributors.filter((c) => c.severity === "info").length;
  const score = Math.min(100, raw + Math.max(0, suspiciousCount - 1) * 4 + Math.max(0, infoCount - 3) * 1);

  const hasSignature = contributors.some((c) => c.severity === "malicious");
  const verdict: RiskVerdict = hasSignature
    ? "malicious"
    : score >= 45
      ? "high-risk-review"
      : score >= 18
        ? "review"
        : "low";

  const summary = hasSignature
    ? "Exact signature match: malicious."
    : verdict === "high-risk-review"
      ? "Several independent suspicious signals. Review this item before trusting it."
      : verdict === "review"
        ? "Suspicious signals present. Review before running or enabling."
        : "Minor signals only. Likely benign, but the rules are not proof.";

  return { score, verdict, contributors, summary };
}
