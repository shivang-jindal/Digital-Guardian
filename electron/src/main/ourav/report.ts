/**
 * Understandable security reports from real engine results.
 *
 * Every item states what was detected, the rule that fired, why it was
 * classified that way, a confidence level, the recommended action, whether an
 * action was actually executed, and how to reverse it. Confidence comes from
 * the evidence source - a signature match is high, a heuristic is never more
 * than medium - and the report says so.
 */

import type { Detection } from "./engine.js";
import type { OurQuarantineEntry } from "@nalorel/shared";
import type { OurSecurityReport } from "@nalorel/shared";

export function buildSecurityReport(
  detections: Detection[],
  quarantine: OurQuarantineEntry[],
): OurSecurityReport {
  const quarantinedHashes = new Set(quarantine.map((q) => q.sha256.toLowerCase()));
  const quarantinedPaths = new Set(quarantine.map((q) => q.originalPath));

  const items = detections.map((d, i) => {
    const isSignature = d.source === "signature";
    const confidence: "high" | "medium" | "low" =
      isSignature ? "high" : d.severity === "suspicious" ? "medium" : "low";
    const executed = quarantinedHashes.has((d.sha256 ?? "").toLowerCase()) || quarantinedPaths.has(d.path);
    const entry = quarantine.find(
      (q) => q.sha256.toLowerCase() === (d.sha256 ?? "").toLowerCase() || q.originalPath === d.path,
    );
    const recommendedAction = isSignature
      ? "Move to quarantine, then investigate the source. If it is legitimate, restore it."
      : d.severity === "suspicious"
        ? "Review the file and its origin first. Quarantine only if you judge it unwanted."
        : "No action needed. This is an informational signal.";
    return {
      id: `${d.rule}-${i}`,
      detected: d.name || d.path,
      rule: d.rule,
      why: d.detail,
      confidence,
      recommendedAction,
      executed: executed ? "quarantined" as const : "none" as const,
      restoreInstruction: entry
        ? `Open Our Shield → Quarantine → Restore for "${entry.id}". The original path is ${entry.originalPath}.`
        : "No action was executed by this report, so there is nothing to restore.",
    };
  });

  const signatureCount = items.filter((i) => i.confidence === "high").length;
  return {
    generatedAt: new Date().toISOString(),
    summary:
      items.length === 0
        ? "The last scan produced no findings. This does not prove the machine is clean."
        : `${items.length} finding(s): ${signatureCount} exact signature match(es), ${items.length - signatureCount} heuristic signal(s).`,
    items,
    limitations: [
      "A heuristic is a reason to review, not proof of maliciousness.",
      "A scan with no findings means our rules matched nothing, not that the machine is safe.",
      "Reports describe the last completed scan only; they are not a live protection state.",
    ],
  };
}
