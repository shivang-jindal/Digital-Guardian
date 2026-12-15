/**
 * Unit tests for the risk classifier.
 *
 * These lock down the product's most important behavioural guarantee: that
 * "no signal" is reported as inconclusive rather than low, and that the level
 * is a deterministic function of the findings.
 */

import { describe, expect, it } from "vitest";
import {
  assessConfidence,
  classifyRisk,
  CONFIDENCE_CAVEAT,
  label,
  maxRisk,
  type ClassifiableFinding,
} from "@nalorel/shared";

const signal = (severity: ClassifiableFinding["severity"], id: string): ClassifiableFinding => ({
  id,
  severity,
  isSignal: true,
});

describe("classifyRisk", () => {
  it("reports inconclusive when there are no signals at all", () => {
    const result = classifyRisk([]);
    expect(result.level).toBe("inconclusive");
    expect(result.contributingFindingIds).toHaveLength(0);
  });

  it("does not let non-signal findings raise the level", () => {
    const result = classifyRisk([
      { id: "info-1", severity: "critical", isSignal: false },
      { id: "info-2", severity: "high", isSignal: false },
    ]);
    // A "critical" observation that is not a signal must not produce a high
    // risk verdict. This is what stops neutral notes from creating false alarms.
    expect(result.level).toBe("inconclusive");
  });

  it("bands single low signals as low concern", () => {
    expect(classifyRisk([signal("low", "a")]).level).toBe("low");
  });

  it("bands a medium signal as needing caution", () => {
    expect(classifyRisk([signal("medium", "a")]).level).toBe("caution");
  });

  it("bands a high signal as high concern", () => {
    expect(classifyRisk([signal("high", "a")]).level).toBe("high");
  });

  it("escalates when signals accumulate", () => {
    const many = Array.from({ length: 3 }, (_, i) => signal("medium", `m${i}`));
    expect(classifyRisk(many).level).toBe("high");
  });

  it("is deterministic for identical input", () => {
    const findings = [signal("medium", "a"), signal("high", "b")];
    expect(classifyRisk(findings)).toEqual(classifyRisk(findings));
  });

  it("lists the contributing findings so a report can cite them", () => {
    const result = classifyRisk([signal("high", "url.brand_lookalike"), signal("low", "url.shortener")]);
    expect(result.contributingFindingIds).toEqual(["url.brand_lookalike", "url.shortener"]);
    expect(result.rationale).toContain("url.brand_lookalike".length > 0 ? "high" : "");
  });

  it("explains itself in the rationale", () => {
    const result = classifyRisk([signal("high", "x"), signal("medium", "y")]);
    expect(result.rationale).toMatch(/weighted score/);
    expect(result.rationale).toMatch(/not a calibrated probability/);
  });

  it("omits an undefined id from contributing findings", () => {
    const result = classifyRisk([{ severity: "high", isSignal: true }]);
    expect(result.contributingFindingIds).toEqual([]);
  });
});

describe("label", () => {
  it("maps every level to a human string", () => {
    expect(label("informational")).toBe("Informational");
    expect(label("low")).toBe("Low concern");
    expect(label("caution")).toBe("Needs caution");
    expect(label("high")).toBe("High concern");
    expect(label("inconclusive")).toBe("Inconclusive");
  });
});

describe("assessConfidence", () => {
  it("is weak when nothing was assessable", () => {
    const result = assessConfidence({ sourceCount: 0, failedProviderCount: 0, assessable: false });
    expect(result.level).toBe("weak");
    expect(result.caveat).toBe(CONFIDENCE_CAVEAT);
  });

  it("is strong only with several clean sources", () => {
    expect(assessConfidence({ sourceCount: 4, failedProviderCount: 0, assessable: true }).level).toBe("strong");
  });

  it("is capped below strong when a provider failed", () => {
    expect(assessConfidence({ sourceCount: 4, failedProviderCount: 1, assessable: true }).level).toBe("moderate");
  });

  it("always carries the non-probability caveat", () => {
    for (const sourceCount of [0, 1, 5]) {
      expect(assessConfidence({ sourceCount, failedProviderCount: 0, assessable: true }).caveat).toContain(
        "not a probability",
      );
    }
  });
});

describe("maxRisk", () => {
  it("returns the highest real level and ignores inconclusive", () => {
    expect(maxRisk(["low", "inconclusive", "high", "caution"])).toBe("high");
  });

  it("defaults to informational for an empty list", () => {
    expect(maxRisk([])).toBe("informational");
  });

  it("does not treat inconclusive as the highest", () => {
    expect(maxRisk(["low", "inconclusive"])).toBe("low");
  });
});
