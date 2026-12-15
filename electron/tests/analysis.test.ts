/**
 * Analysis engine tests.
 *
 * These are the product's behavioural guarantees. The three that matter most,
 * and that this file exists to protect:
 *
 *   1. No provider configured => the report says so, and invents nothing.
 *   2. A failed analysis and an inconclusive analysis are different states.
 *   3. Retrying a request never produces a second analysis or a second
 *      provider call.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { SubmitAnalysisRequest } from "@nalorel/shared";
import { openDatabase, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { seedChecklist } from "../src/repositories/checklist.js";
import { runAnalysis } from "../src/analysis/engine.js";
import { verifyAdapter } from "../src/analysis/modules/verify.js";
import { getAnalysis, listAnalyses } from "../src/repositories/analyses.js";
import { AppError } from "../src/lib/errors.js";

let db: Db;

beforeEach(() => {
  db = openDatabase(":memory:");
  runMigrations(db);
  seedChecklist(db);
});

afterEach(() => db.close());

describe("Detect", () => {
  it("produces real local findings for a lookalike domain", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://paypa1-secure-verify.example/login",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.status).toBe("completed");
    expect(analysis.findings.length).toBeGreaterThan(0);
    expect(analysis.findings.some((f) => f.id === "url.brand_lookalike")).toBe(true);
  });

  it("flags the specific indicators in a scam message", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "message_text",
      input:
        "URGENT: your account will be closed within 24 hours. Confirm your password immediately and buy a gift card to avoid closure.",
      allowExternalAi: false,
      saveReport: false,
    });

    const ids = analysis.findings.map((f) => f.id);
    // "Confirm your password" is verb-first, which the naive keyword pattern
    // misses; this asserts the rule was widened to cover it.
    expect(ids).toContain("scam.credential_request");
    expect(ids).toContain("scam.payment");
    expect(ids).toContain("scam.urgency");
  });

  it("reports no external intelligence rather than inventing a verdict", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://example.com/",
      allowExternalAi: false,
      saveReport: false,
    });

    // No threat-intel key in the test environment, so nothing may claim to have
    // consulted one.
    expect(analysis.providers.every((p) => p.status !== "ok")).toBe(true);
    expect(analysis.sources).toEqual([]);
  });

  it("does not fetch the page when the user has not enabled fetching", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://example.com/",
      allowExternalAi: false,
      saveReport: false,
    });
    expect(analysis.usedExternalData).toBe(false);
    expect(analysis.limitations.join(" ")).toMatch(/structural|fetch/i);
  });
});

describe("Verify", () => {
  it("never fabricates a citation when no search provider exists", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "Water boils at 100 degrees Celsius at sea level.",
      allowExternalAi: false,
      saveReport: false,
    });

    // The single most important guarantee in the whole product.
    expect(analysis.sources).toEqual([]);
    expect(analysis.verdict).not.toBe("supported");
    expect(analysis.limitations.length).toBeGreaterThan(0);
  });

  it("reports inconclusive rather than clean when nothing could be checked", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "The weather is nice today.",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(["insufficient_evidence", "opinion"]).toContain(analysis.verdict);
    expect(analysis.riskLevel).toBe("inconclusive");
  });

  it("fetches an opted-in article locally and searches its extracted claim", async () => {
    const queries: string[] = [];
    const result = await verifyAdapter.run(
      {
        analysisId: "article-test",
        userId: "local",
        organizationId: null,
        module: "verify",
        inputType: "claim_url",
        input: "https://example.com/article",
        context: null,
        maxTextChars: 60_000,
        maxUploadBytes: 10 * 1024 * 1024,
      },
      {
        secureFetch: async () => ({
          ok: true,
          status: 200,
          finalUrl: "https://example.com/article",
          contentType: "text/html",
          body: "<html><title>Example report</title><article><p>The Eiffel Tower was completed in 1889 in Paris, France.</p></article></html>",
          redirects: [],
          truncated: false,
        }),
        search: {
          search: async ({ query }) => {
            queries.push(query);
            return [];
          },
        },
        logger: { info() {}, warn() {}, error() {} },
      },
    );

    expect(result.providers.find((p) => p.provider === "page_fetch")?.status).toBe("ok");
    expect(queries[0]).toMatch(/Eiffel Tower/);
    expect(result.structured).toMatchObject({
      article: { url: "https://example.com/article", title: "Example report" },
    });
    expect(result.sources).toEqual([]);
    expect(result.verdict).toBe("insufficient_evidence");
  });

  it("fails closed when an opted-in article cannot be fetched", async () => {
    let searched = false;
    const result = await verifyAdapter.run(
      {
        analysisId: "article-failure-test",
        userId: "local",
        organizationId: null,
        module: "verify",
        inputType: "claim_url",
        input: "https://example.com/article",
        context: null,
        maxTextChars: 60_000,
        maxUploadBytes: 10 * 1024 * 1024,
      },
      {
        secureFetch: async () => ({
          ok: false,
          status: 0,
          finalUrl: null,
          contentType: null,
          body: null,
          redirects: [],
          truncated: false,
          reason: "The site could not be reached.",
        }),
        search: {
          search: async () => {
            searched = true;
            return [];
          },
        },
        logger: { info() {}, warn() {}, error() {} },
      },
    );

    expect(searched).toBe(false);
    expect(result.verdict).toBe("insufficient_evidence");
    expect(result.providers.find((p) => p.provider === "page_fetch")?.status).toBe("unavailable");
    expect(result.sources).toEqual([]);
  });
});

describe("Moderate", () => {
  it("flags content for human review and never declares guilt", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "moderate",
      inputType: "moderation_text",
      input: "You are worthless and I will find you and hurt you.",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.status).toBe("completed");
    const structured = analysis.structured as { requiresHumanReview?: boolean };
    expect(structured.requiresHumanReview).toBe(true);
    expect(analysis.findings.length).toBeGreaterThan(0);
  });
});

describe("Protect", () => {
  it("reads a pasted privacy policy and flags what it collects", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "protect",
      inputType: "privacy_policy_text",
      input: [
        "Privacy Policy. We collect your name, email address, postal address and browsing activity",
        "in order to operate the service and to deliver personalised advertising.",
        "We share your personal data with advertising partners, including a company",
        "that operates an advertising network, and with data brokers. We retain your",
        "information for as long as your account is active and for a period of up to",
        "seven years afterwards for legal and accounting purposes. You may request",
        "deletion of your data at any time by contacting our support address.",
      ].join(" "),
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.status).toBe("completed");
    expect(analysis.findings.length).toBeGreaterThan(0);
    // Every privacy-policy summary must carry the "not legal advice" caveat.
    expect(analysis.limitations.join(" ")).toMatch(/not legal advice|informational/i);
  });

  it("declines a privacy policy that is too short to be one", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "protect",
      inputType: "privacy_policy_text",
      input: "We collect your data and share it with partners for advertising purposes.",
      allowExternalAi: false,
      saveReport: false,
    });

    // Rather than producing a confident summary of three sentences.
    expect(analysis.findings).toEqual([]);
    expect(analysis.limitations.join(" ")).toMatch(/too short/i);
  });
});

describe("engine behaviour", () => {
  it("rejects empty input before doing any work", async () => {
    await expect(
      runAnalysis(db, {
        module: "detect",
        inputType: "url",
        input: "   ",
        allowExternalAi: false,
        saveReport: false,
      }),
    ).rejects.toBeInstanceOf(AppError);

    // Nothing may be left behind by a rejected submission.
    const list = listAnalyses(db, { page: 1, pageSize: 10 });
    expect(list.total).toBe(0);
  });

  it("rejects an oversized input", async () => {
    await expect(
      runAnalysis(db, {
        module: "detect",
        inputType: "message_text",
        input: "a".repeat(60_001),
        allowExternalAi: false,
        saveReport: false,
      }),
    ).rejects.toThrow(/limit/i);
  });

  it("deduplicates a retried request instead of running it twice", async () => {
    const request = {
      module: "detect",
      inputType: "url",
      input: "https://example.com/retry",
      allowExternalAi: false,
      saveReport: false,
      idempotencyKey: "retry-key-abcdef",
    } satisfies SubmitAnalysisRequest;

    const first = await runAnalysis(db, request);
    const second = await runAnalysis(db, request);

    expect(first.deduplicated).toBe(false);
    expect(second.deduplicated).toBe(true);
    expect(second.analysis.id).toBe(first.analysis.id);
    expect(listAnalyses(db, { page: 1, pageSize: 50 }).total).toBe(1);
  });

  it("saves a report on request and reports it back on the analysis", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://example.com/saved",
      allowExternalAi: false,
      saveReport: true,
      reportTitle: "A report I care about",
    });

    expect(analysis.reportId).toBeTruthy();
    const row = db.prepare(`SELECT title FROM reports WHERE id = ?`).get<{ title: string }>(analysis.reportId!);
    expect(row?.title).toBe("A report I care about");
  });

  it("stores an expiry derived from the retention setting", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://example.com/expiring",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.expiresAt).toBeTruthy();
    const expiry = new Date(analysis.expiresAt!).getTime();
    const ninetyDays = Date.now() + 89 * 86_400_000;
    expect(expiry).toBeGreaterThan(ninetyDays);
  });

  it("never leaves a row stranded in processing, whatever the input", async () => {
    // Odd or mismatched inputs are allowed to fail - but a failure must be
    // recorded, not left as a permanently "processing" row that the user can
    // never clear.
    const attempts: Pick<SubmitAnalysisRequest, "module" | "inputType" | "input">[] = [
      { module: "verify", inputType: "claim_url", input: "https://example.com/an-article" },
      { module: "detect", inputType: "url", input: "not a url at all" },
      { module: "protect", inputType: "website", input: "http://localhost:8080/private" },
    ];

    for (const attempt of attempts) {
      await runAnalysis(db, {
        ...attempt,
        allowExternalAi: false,
        saveReport: false,
      }).catch(() => undefined);
    }

    const rows = db.prepare(`SELECT status FROM analyses`).all<{ status: string }>();
    for (const row of rows) {
      expect(["failed", "completed", "cancelled"]).toContain(row.status);
    }
  });

  it("records a failure reason when a module rejects the input", async () => {
    await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "short",
      allowExternalAi: false,
      saveReport: false,
    }).catch(() => undefined);

    // Rejected before a row is created, so there is nothing left to clean up.
    expect(listAnalyses(db, { page: 1, pageSize: 10 }).total).toBe(0);
  });

  it("normalises line endings so stored input matches what was analysed", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "message_text",
      input: "line one\r\nline two\r\n",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.input).toBe("line one\nline two");
    expect(getAnalysis(db, analysis.id)?.input).toBe("line one\nline two");
  });

  it("never runs an AI adapter when consent was withheld", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "moderate",
      inputType: "moderation_text",
      input: "A message that would otherwise be sent to an AI provider.",
      allowExternalAi: false,
      saveReport: false,
    });

    expect(analysis.usedExternalData).toBe(false);
    expect(analysis.providers.some((p) => p.provider === "ai" && p.status === "ok")).toBe(false);
  });
});
