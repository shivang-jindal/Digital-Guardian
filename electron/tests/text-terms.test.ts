/**
 * Term scanning for moderation.
 *
 * The threat/insult lists are documented as whole-word matches so that
 * ordinary words are never read as abuse ("diet" is not "die", "skilled" is
 * not "kill").
 */

import { describe, expect, it } from "vitest";
import { INSULT_TERMS, THREAT_TERMS, scanTerms } from "@nalorel/shared";

describe("scanTerms matches whole words only", () => {
  it("does not flag a threat term inside an innocent word", () => {
    expect(scanTerms("I started a new diet", THREAT_TERMS, "threat")).toEqual([]);
    expect(scanTerms("a skilled worker", THREAT_TERMS, "threat")).toEqual([]);
    expect(scanTerms("the dead sea scrolls", THREAT_TERMS, "threat").map((hit) => hit.match)).toEqual(["dead"]);
  });

  it("still flags a real threat and reports its position", () => {
    const hits = scanTerms("I will kill you", THREAT_TERMS, "threat");
    expect(hits).toHaveLength(1);
    expect(hits[0]?.match).toBe("kill");
    expect(hits[0]?.index).toBe(7);
  });

  it("matches a multi-word term with boundaries on both sides", () => {
    const hits = scanTerms("please kill yourself now", THREAT_TERMS, "threat");
    expect(hits.some((hit) => hit.match === "kill yourself")).toBe(true);
  });

  it("does not flag an insult inside a longer word", () => {
    const matches = scanTerms("the clownfish is a loser", INSULT_TERMS, "insult").map((hit) => hit.match);
    expect(matches).not.toContain("clown");
    expect(matches).toContain("loser");
  });
});
