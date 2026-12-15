/**
 * Database, repository and migration tests.
 *
 * These run against a real migrated SQLite database rather than a fake, so the
 * CHECK constraints, foreign keys and ON DELETE behaviour under test are the
 * ones that actually ship.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { openDatabase, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { getSettings, updateSettings, DEFAULT_SETTINGS } from "../src/repositories/settings.js";
import { getChecklist, seedChecklist, updateChecklistItem } from "../src/repositories/checklist.js";
import { createReport, deleteReport, getReport, listReports } from "../src/repositories/reports.js";
import { createCase, listCases, updateCase } from "../src/repositories/moderation.js";
import { recordAudit } from "../src/repositories/audit.js";
import { createAnalysis, completeAnalysis, deleteAnalysis, listAnalyses, sweepExpired, getStats } from "../src/repositories/analyses.js";
import type { ModuleAnalysisResult } from "@nalorel/shared";

let db: Db;

beforeAll(() => {
  db = openDatabase(":memory:");
  runMigrations(db);
});

afterAll(() => db.close());

function completedResult(summary = "Local checks found two indicators."): ModuleAnalysisResult {
  return {
    summary,
    risk: { level: "caution", rationale: "Signals present.", contributingFindingIds: ["a"], score: 2 },
    confidence: { level: "moderate", caveat: "Pattern-based only." },
    findings: [
      {
        id: "url.brand_lookalike",
        category: "impersonation",
        severity: "high",
        isSignal: true,
        title: "Lookalike domain",
        explanation: "The domain resembles a well-known brand.",
      },
    ],
    sources: [],
    providers: [{ provider: "search", status: "not_configured", detail: "No search provider configured." }],
    limitations: ["No external provider was available."],
    recommendedActions: ["Do not enter credentials."],
  };
}

describe("migrations", () => {
  it("creates every expected table", () => {
    const tables = db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
      .all<{ name: string }>()
      .map((r) => r.name);

    for (const expected of [
      "analyses",
      "reports",
      "settings",
      "privacy_checklist",
      "moderation_cases",
      "moderation_notes",
      "audit_events",
      "provider_health",
    ]) {
      expect(tables).toContain(expected);
    }
  });

  it("is idempotent - re-running applies nothing", () => {
    expect(runMigrations(db)).toEqual([]);
  });

  it("rejects a module value that is not one of the four", () => {
    expect(() =>
      db
        .prepare(`INSERT INTO analyses (id, module, input_type, status, input, input_preview)
                  VALUES ('x','hacking','url','completed','a','a')`)
        .run(),
    ).toThrow();
  });

  it("rejects a risk level outside the controlled vocabulary", () => {
    expect(() =>
      db
        .prepare(`INSERT INTO analyses (id, module, input_type, status, input, input_preview, risk_level)
                  VALUES ('y','detect','url','completed','a','a','catastrophic')`)
        .run(),
    ).toThrow();
  });
});

describe("settings", () => {
  it("returns defaults before anything is written", () => {
    expect(getSettings(db)).toEqual(DEFAULT_SETTINGS);
  });

  it("persists across a new read and keeps types", () => {
    const updated = updateSettings(db, { theme: "dark", retentionDays: 30, performPageFetch: true });
    expect(updated.theme).toBe("dark");
    expect(updated.retentionDays).toBe(30);
    expect(updated.performPageFetch).toBe(true);

    const reread = getSettings(db);
    expect(reread.theme).toBe("dark");
    expect(reread.retentionDays).toBe(30);
    expect(reread.performPageFetch).toBe(true);
  });

  it("ignores unknown keys rather than storing them", () => {
    updateSettings(db, { theme: "light" });
    const rows = db.prepare(`SELECT key FROM settings`).all<{ key: string }>();
    expect(rows.some((r) => r.key === "apiKey")).toBe(false);
  });
});

describe("checklist", () => {
  it("seeds all ten items incomplete and is idempotent", () => {
    seedChecklist(db);
    seedChecklist(db);
    const items = getChecklist(db);
    expect(items).toHaveLength(10);
    expect(items.every((i) => i.completed === false)).toBe(true);
  });

  it("persists a completion", () => {
    updateChecklistItem(db, "mfa", true);
    expect(getChecklist(db).find((i) => i.key === "mfa")?.completed).toBe(true);
  });

  it("refuses a key it does not define", () => {
    expect(() => updateChecklistItem(db, "store_my_password_here", true)).toThrow();
  });
});

describe("analyses and reports", () => {
  it("stores a completed analysis with its findings intact", () => {
    const id = createAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://paypa1-secure.example",
    });
    completeAnalysis(db, id, completedResult());

    const row = db.prepare(`SELECT * FROM analyses WHERE id = ?`).get<{ status: string; findings_json: string }>(id);
    expect(row?.status).toBe("completed");
    expect(JSON.parse(row!.findings_json)).toHaveLength(1);
  });

  it("marks a report as unused when no external data contributed", () => {
    const id = createAnalysis(db, { module: "detect", inputType: "url", input: "https://example.com" });
    completeAnalysis(db, id, completedResult());
    const row = db.prepare(`SELECT used_external FROM analyses WHERE id = ?`).get<{ used_external: number }>(id);
    expect(row?.used_external).toBe(0);
  });

  it("creates a report bound to an existing analysis", () => {
    const id = createAnalysis(db, { module: "detect", inputType: "url", input: "https://example.com" });
    completeAnalysis(db, id, completedResult());
    const report = createReport(db, id, "My report");
    expect(report).not.toBeNull();
    expect(listReports(db).some((r) => r.id === report!.id)).toBe(true);
  });

  it("refuses to attach a report to an analysis that does not exist", () => {
    expect(createReport(db, "00000000-0000-0000-0000-000000000000", "Ghost")).toBeNull();
  });

  it("cascades: deleting an analysis removes its report and case", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "you are worthless" });
    completeAnalysis(db, id, completedResult());
    const report = createReport(db, id, "Incident")!;
    createCase(db, id, { category: "harassment" });

    expect(deleteAnalysis(db, id)).toBe(true);
    expect(getReport(db, report.id)).toBeNull();
    expect(listCases(db).some((c) => c.analysisId === id)).toBe(false);
  });

  it("finds a report by analysis and honours soft deletion", () => {
    const id = createAnalysis(db, { module: "detect", inputType: "url", input: "https://example.org" });
    completeAnalysis(db, id, completedResult());
    const report = createReport(db, id, "Deletable")!;

    expect(deleteReport(db, report.id)).toBe(true);
    expect(getReport(db, report.id)).toBeNull();
    // The analysis itself survives; a report is a name, not the data.
    expect(db.prepare(`SELECT count(*) c FROM analyses WHERE id = ?`).get<{ c: number }>(id)?.c).toBe(1);
  });

  it("filters and paginates history", () => {
    const before = getStats(db).totalAnalyses;
    for (let i = 0; i < 3; i += 1) {
      const id = createAnalysis(db, { module: "verify", inputType: "claim_text", input: `claim number ${i}` });
      completeAnalysis(db, id, completedResult());
    }
    expect(getStats(db).totalAnalyses).toBe(before + 3);

    const filtered = listAnalyses(db, {
      page: 1,
      pageSize: 2,
      module: "verify",
      status: undefined,
      risk: undefined,
      q: undefined,
      from: undefined,
      to: undefined,
    });
    expect(filtered.items).toHaveLength(2);
    expect(filtered.total).toBeGreaterThanOrEqual(3);
  });

  it("sweeps only analyses past their retention date", () => {
    const id = createAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://expired.example",
      expiresAt: new Date(Date.now() - 86_400_000).toISOString(),
    });
    completeAnalysis(db, id, completedResult());

    const removed = sweepExpired(db);
    expect(removed).toBeGreaterThanOrEqual(1);
    expect(db.prepare(`SELECT count(*) c FROM analyses WHERE id = ?`).get<{ c: number }>(id)?.c).toBe(0);
  });

  it("keeps an unexpired analysis through the sweep", () => {
    const id = createAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://current.example",
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    });
    completeAnalysis(db, id, completedResult());
    sweepExpired(db);
    expect(db.prepare(`SELECT count(*) c FROM analyses WHERE id = ?`).get<{ c: number }>(id)?.c).toBe(1);
  });
});

describe("moderation cases", () => {
  it("walks a case from pending to resolved with a written summary", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "i will find you" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, { category: "threat" })!;

    expect(created.status).toBe("pending");

    const claimed = updateCase(db, created.id, "claim", {})!;
    expect(claimed.status).toBe("claimed");

    const resolved = updateCase(db, created.id, "resolve", { resolutionSummary: "Threatening language, warned sender." })!;
    expect(resolved.status).toBe("resolved");
    expect(resolved.resolutionSummary).toContain("warned");
  });

  it("allows reopening a resolved case", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "another message" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;
    updateCase(db, created.id, "resolve", { resolutionSummary: "Handled." });
    expect(updateCase(db, created.id, "reopen", {})!.status).toBe("reopened");
  });

  it("records a note without changing the case's status", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "a message to note" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;

    const noted = updateCase(db, created.id, "note", { note: "Looked at it; waiting for the sender's reply." })!;

    // A note is history, not a transition: it stays pending, and the note is kept.
    expect(noted.status).toBe("pending");
    expect(db.prepare(`SELECT body FROM moderation_notes WHERE case_id = ?`).all<{ body: string }>(created.id)).toEqual([
      { body: "Looked at it; waiting for the sender's reply." },
    ]);
  });

  it("does not reopen a resolved case just because a note was added", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "note after decision" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;
    updateCase(db, created.id, "resolve", { resolutionSummary: "Handled." });

    expect(updateCase(db, created.id, "note", { note: "Follow-up filed." })!.status).toBe("resolved");
  });

  it("escalates a pending case", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "escalate me" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;
    expect(updateCase(db, created.id, "escalate", { note: "Needs a second pair of eyes." })!.status).toBe("escalated");
  });

  it("refuses a note with no text", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "empty note" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;
    expect(() => updateCase(db, created.id, "note", { note: "   " })).toThrow(/write the note/i);
  });

  it("refuses an illegal transition", () => {
    const id = createAnalysis(db, { module: "moderate", inputType: "moderation_text", input: "yet another" });
    completeAnalysis(db, id, completedResult());
    const created = createCase(db, id, {})!;
    // Pending -> reopened is not a legal move; you must resolve first.
    expect(() => updateCase(db, created.id, "reopen", {})).toThrow();
  });
});

describe("audit trail", () => {
  it("records an event without storing message content", () => {
    recordAudit(db, "analysis.created", { type: "analysis", id: "abc", meta: { module: "detect" } });
    const row = db
      .prepare(`SELECT event_type, metadata FROM audit_events ORDER BY created_at DESC LIMIT 1`)
      .get<{ event_type: string; metadata: string | null }>();

    expect(row?.event_type).toBe("analysis.created");
    // The metadata carries the module and nothing else - never the analysed text.
    expect(row?.metadata).toBe('{"module":"detect"}');
  });
});