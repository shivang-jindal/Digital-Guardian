/**
 * Backup and restore tests.
 *
 * The properties that matter are not "a file was written". They are:
 *
 *   - a backup taken here restores into a fresh database with the analysis
 *     content intact, not just row counts;
 *   - restoring never overwrites or deletes what is already there, so the
 *     wrong file cannot destroy anything;
 *   - a malformed or hostile file changes NOTHING - the failure happens inside
 *     one transaction that rolls back;
 *   - the file does not carry secrets, and says so itself.
 */

import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { createAnalysis, completeAnalysis } from "../src/repositories/analyses.js";
import { createReport, listReports } from "../src/repositories/reports.js";
import { createCase, getCaseNotes, listCases } from "../src/repositories/moderation.js";
import { getChecklist, seedChecklist, updateChecklistItem } from "../src/repositories/checklist.js";
import { getSettings, updateSettings } from "../src/repositories/settings.js";
import { recordAudit } from "../src/repositories/audit.js";
import { createBackup, lastBackupAt, readBackupText, restoreBackup } from "../src/main/backup.js";
import type { ModuleAnalysisResult } from "@nalorel/shared";

let dir: string;
let source: Db;
let backupPath: string;

function completedResult(summary = "Two indicators were found."): ModuleAnalysisResult {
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

function migrated(): Db {
  const db = openDatabase(":memory:");
  runMigrations(db);
  seedChecklist(db);
  return db;
}

function analysisId(db: Db, input = "https://paypa1-secure.example"): string {
  const id = createAnalysis(db, { module: "detect", inputType: "url", input });
  completeAnalysis(db, id, completedResult());
  return id;
}

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "dg-backup-"));
});

afterAll(() => {
  source?.close();
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  source?.close();
  source = migrated();
  backupPath = join(dir, `backup-${Date.now()}.json`);

  const id = analysisId(source);
  createReport(source, id, "Phishing report");
  const caseId = createCase(source, id, { category: "harassment", note: "Original note." })!;
  createCase(source, analysisId(source, "https://second.example"), {});
  recordAudit(source, "case.updated", { type: "case", id: caseId.id });
  updateSettings(source, { theme: "dark", retentionDays: 30 });
  updateChecklistItem(source, "mfa", true);
});

describe("creating a backup", () => {
  it("writes a readable file and reports what it contains", async () => {
    const result = await createBackup(source, backupPath, "0.1.0-test");

    expect(result.filename).toBe(backupPath.split(/[\\/]/).pop());
    expect(result.sizeBytes).toBeGreaterThan(100);
    expect(result.tables.map((t) => t.table)).toEqual([
      "analyses",
      "reports",
      "moderation_cases",
      "moderation_notes",
      "settings",
      "privacy_checklist",
      "audit_events",
    ]);
    expect(result.tables.find((t) => t.table === "analyses")?.rows).toBe(2);

    const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
    expect(parsed.format).toBe("digital-guardian-backup");
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.tables.analyses).toHaveLength(2);
  });

  it("records when the backup was taken, so the status line is not a guess", async () => {
    expect(lastBackupAt(source)).toBeNull();
    const result = await createBackup(source, backupPath, "0.1.0-test");
    expect(lastBackupAt(source)).toBe(result.createdAt);
  });

  it("keeps install-local settings out of the file", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
    const keys = parsed.tables.settings.map((r: { key: string }) => r.key);
    expect(keys).not.toContain("backup.last_created_at");
    expect(keys).toContain("theme");
  });

  it("carries no credential, vault or authenticator table, and says what is missing", async () => {
    const result = await createBackup(source, backupPath, "0.1.0-test");
    const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
    const tables = Object.keys(parsed.tables);

    for (const forbidden of ["credentials", "vault", "totp", "license", "session"]) {
      expect(tables).not.toContain(forbidden);
    }
    expect(result.excludes.join(" ")).toMatch(/API keys/);
    expect(parsed.note).toMatch(/does not contain credentials/i);
  });
});

describe("restoring a backup", () => {
  it("round-trips the content, not just the counts", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const target = migrated();

    try {
      const result = await restoreBackup(target, backupPath);

      expect(result.totalInserted).toBeGreaterThan(0);
      expect(result.totalSkipped).toBe(0);
      expect(result.backupAppVersion).toBe("0.1.0-test");

      const restored = target
        .prepare(`SELECT input, findings_json, summary FROM analyses WHERE input = ?`)
        .get<{ input: string; findings_json: string; summary: string }>("https://paypa1-secure.example");
      expect(restored).not.toBeNull();
      expect(JSON.parse(restored!.findings_json)[0].title).toBe("Lookalike domain");
      expect(restored!.summary).toBe("Two indicators were found.");

      expect(listReports(target)).toHaveLength(1);
      expect(listCases(target)).toHaveLength(2);
      const caseId = listCases(target).find((c) => c.category === "harassment")!.id;
      expect(getCaseNotes(target, caseId).map((n) => n.body)).toContain("Original note.");

      expect(getSettings(target).theme).toBe("dark");
      expect(getChecklist(target).find((i) => i.key === "mfa")?.completed).toBe(true);
    } finally {
      target.close();
    }
  });

  it("is idempotent: restoring the same file twice adds nothing the second time", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const target = migrated();

    try {
      const first = await restoreBackup(target, backupPath);
      const second = await restoreBackup(target, backupPath);

      expect(first.totalInserted).toBeGreaterThan(0);
      expect(second.totalInserted).toBe(0);
      // Content rows are reported as already present; preference rows are
      // reported as replaced, not as new.
      expect(second.totalSkipped).toBeGreaterThan(0);
      expect(second.totalUpdated).toBe(
        first.inserted.settings! + first.inserted.privacy_checklist! + first.updated.privacy_checklist!,
      );
      expect(target.prepare(`SELECT count(*) c FROM analyses`).get<{ c: number }>()?.c).toBe(2);
    } finally {
      target.close();
    }
  });

  it("never overwrites a content row or deletes anything, but does restore preferences", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const target = migrated();

    try {
      updateSettings(target, { theme: "light" });
      const keptId = analysisId(target, "https://only-on-this-machine.example");

      // A local analysis that happens to share an id with one in the file: the
      // file must not be allowed to replace its content.
      const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
      const sameId = parsed.tables.analyses[0].id as string;
      target
        .prepare(
          `INSERT INTO analyses (id, module, input_type, status, input, input_preview, summary)
           VALUES (?, 'detect', 'url', 'completed', 'local input', 'local', 'local version')`,
        )
        .run(sameId);

      const result = await restoreBackup(target, backupPath);

      // Content is additive only.
      expect(target.prepare(`SELECT count(*) c FROM analyses WHERE id = ?`).get<{ c: number }>(keptId)?.c).toBe(1);
      expect(
        target.prepare(`SELECT summary FROM analyses WHERE id = ?`).get<{ summary: string }>(sameId)?.summary,
      ).toBe("local version");
      expect(result.skipped.analyses).toBeGreaterThanOrEqual(1);

      // Preferences and checklist progress are what a restore exists to bring
      // back, so those rows are replaced by the backup's values.
      expect(getSettings(target).theme).toBe("dark");
      expect(getChecklist(target).find((i) => i.key === "mfa")?.completed).toBe(true);
      expect(result.updated.settings).toBeGreaterThan(0);
      expect(result.updated.privacy_checklist).toBe(10);
    } finally {
      target.close();
    }
  });

  it("says the backup is old rather than silently accepting a newer one", async () => {
    writeFileSync(
      backupPath,
      JSON.stringify({ format: "digital-guardian-backup", schemaVersion: 99, createdAt: "x", appVersion: "9", tables: {} }),
    );
    const target = migrated();
    try {
      await expect(restoreBackup(target, backupPath)).rejects.toThrow(/newer version/i);
    } finally {
      target.close();
    }
  });

  it("refuses a file that is not JSON", async () => {
    writeFileSync(backupPath, "not json at all");
    const target = migrated();
    try {
      await expect(restoreBackup(target, backupPath)).rejects.toThrow(/not valid JSON/i);
    } finally {
      target.close();
    }
  });

  it("refuses JSON that is not a Digital Guardian backup", async () => {
    writeFileSync(backupPath, JSON.stringify({ hello: "world" }));
    const target = migrated();
    try {
      await expect(restoreBackup(target, backupPath)).rejects.toThrow(/not a Digital Guardian backup/i);
    } finally {
      target.close();
    }
  });

  it("changes nothing when a row carries a field this version does not know", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
    parsed.tables.analyses[0].injected_column = "value";
    writeFileSync(backupPath, JSON.stringify(parsed));

    const target = migrated();
    try {
      await expect(restoreBackup(target, backupPath)).rejects.toThrow(/does not understand/i);
      // The whole restore rolled back: not one analysis from the file landed.
      expect(target.prepare(`SELECT count(*) c FROM analyses`).get<{ c: number }>()?.c).toBe(0);
      expect(target.prepare(`SELECT count(*) c FROM reports`).get<{ c: number }>()?.c).toBe(0);
    } finally {
      target.close();
    }
  });

  it("rolls the whole restore back when a foreign key does not resolve", async () => {
    await createBackup(source, backupPath, "0.1.0-test");
    const parsed = JSON.parse(readFileSync(backupPath, "utf8"));
    // A report pointing at an analysis that is not in the file.
    parsed.tables.analyses = [];
    writeFileSync(backupPath, JSON.stringify(parsed));

    const target = migrated();
    try {
      await expect(restoreBackup(target, backupPath)).rejects.toThrow(/Nothing was changed/i);
      expect(target.prepare(`SELECT count(*) c FROM reports`).get<{ c: number }>()?.c).toBe(0);
      expect(target.prepare(`SELECT count(*) c FROM moderation_cases`).get<{ c: number }>()?.c).toBe(0);
    } finally {
      target.close();
    }
  });

  it("refuses an oversized file before reading it into memory", async () => {
    // The cap exists to bound memory against a hostile file. Checking it only
    // after readFile() would already have paid the cost, so the decision must
    // come from the directory entry (stat) alone.
    writeFileSync(backupPath, "0123456789");
    await expect(readBackupText(backupPath, 4)).rejects.toMatchObject({ code: "payload_too_large" });
    await expect(readBackupText(backupPath, 100)).resolves.toBe("0123456789");
  });
});
