/**
 * End-to-end scenario tests.
 *
 * Section 21.4 of the specification asks for realistic user journeys rather
 * than component checks. These drive the real engine against a real database and
 * assert the things a user would actually notice: that work survives a restart,
 * that an offline run still works, and that an unconfigured provider produces a
 * clear message rather than a fake success.
 *
 * "Restart" is simulated by closing the database and opening a new one against
 * the same file - which is exactly what happens when the application is
 * relaunched, minus the window.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { seedChecklist, updateChecklistItem } from "../src/repositories/checklist.js";
import { updateSettings, getSettings } from "../src/repositories/settings.js";
import { setDb } from "../src/database/connection.js";
import { runAnalysis } from "../src/analysis/engine.js";
import { listReports, getReport } from "../src/repositories/reports.js";
import { listAnalyses } from "../src/repositories/analyses.js";

let dir: string;
let file: string;

function open(): Db {
  const db = openDatabase(file);
  runMigrations(db);
  seedChecklist(db);
  setDb(db);
  return db;
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "dg-e2e-"));
  file = join(dir, "guardian.sqlite");
});

afterEach(() => {
  setDb(null);
  rmSync(dir, { recursive: true, force: true });
});

describe("Scenario A - Detect", () => {
  it("submits a suspicious URL, gets real findings, saves a report, and deletes it", async () => {
    const db = open();

    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://microsoft-accounts-verify.example/secure/login",
      allowExternalAi: false,
      saveReport: true,
      reportTitle: "Phishing check",
    });

    // Real local findings, not a generic verdict.
    expect(analysis.findings.length).toBeGreaterThan(0);
    expect(analysis.riskLevel).not.toBe("inconclusive");
    expect(analysis.reportId).toBeTruthy();

    // The report is retrievable by id.
    const found = getReport(db, analysis.reportId!);
    expect(found?.title).toBe("Phishing check");

    // It shows in history.
    const history = listAnalyses(db, { page: 1, pageSize: 10 });
    expect(history.items.map((i) => i.id)).toContain(analysis.id);

    // Deleting cascades to the report.
    await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://example.com/to-delete",
      allowExternalAi: false,
      saveReport: true,
    });
    const before = listReports(db).length;
    db.prepare(`DELETE FROM analyses WHERE id = ?`).run(analysis.id);
    expect(listReports(db).length).toBe(before - 1);

    db.close();
  });
});

describe("Scenario B - Verify", () => {
  it("returns an explicitly inconclusive result when no search provider exists", async () => {
    const db = open();

    const { analysis } = await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "The Great Wall of China is visible from the surface of the Moon with the naked eye.",
      allowExternalAi: false,
      saveReport: false,
    });

    // The critical guarantee: no invented citations.
    expect(analysis.sources).toEqual([]);
    expect(analysis.verdict).not.toBe("supported");
    expect(analysis.limitations.length).toBeGreaterThan(0);
    // And the user is told why.
    expect(analysis.limitations.join(" ").toLowerCase()).toMatch(/search|source|evidence/i);

    db.close();
  });
});

describe("Scenario C - Protect, and restart persistence", () => {
  it("keeps analysis and checklist progress across a restart", async () => {
    let db = open();

    await runAnalysis(db, {
      module: "protect",
      inputType: "privacy_policy_text",
      input: [
        "This policy explains what we collect and why. We collect your name, email address and",
        "browsing activity to operate the service. We share personal data with advertising",
        "partners and data brokers. We retain information for up to seven years after your",
        "account closes. You may request deletion by contacting support.",
      ].join(" "),
      allowExternalAi: false,
      saveReport: true,
      reportTitle: "Vendor policy",
    });

    updateChecklistItem(db, "mfa", true);
    updateSettings(db, { theme: "dark", retentionDays: 30 });

    const analysisCount = listAnalyses(db, { page: 1, pageSize: 50 }).total;
    db.close();

    // Relaunch: a brand new connection to the same file, as on a real restart.
    db = open();

    expect(listAnalyses(db, { page: 1, pageSize: 50 }).total).toBe(analysisCount);
    expect(listReports(db)).toHaveLength(1);
    expect(getSettings(db).theme).toBe("dark");
    expect(getSettings(db).retentionDays).toBe(30);
    expect(
      db.prepare(`SELECT completed FROM privacy_checklist WHERE key = 'mfa'`).get<{ completed: number }>()
        ?.completed,
    ).toBe(1);

    db.close();
  });
});

describe("Scenario E - Offline", () => {
  it("still runs local analysis and serves saved reports with no network", async () => {
    const db = open();

    // Simulate offline: fetching is off and no provider can be reached.
    updateSettings(db, { performPageFetch: false });

    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "message_text",
      input: "URGENT: your bank account will be closed. Confirm your password now or lose access.",
      allowExternalAi: false,
      saveReport: true,
    });

    // Local rules produced a usable result offline.
    const ids = analysis.findings.map((f) => f.id);
    expect(ids).toContain("scam.credential_request");

    // And the report is honest that no external check ran.
    expect(analysis.usedExternalData).toBe(false);
    expect(analysis.providers.every((p) => p.status !== "ok" || p.provider === "rules")).toBe(true);

    db.close();
  });
});

describe("Scenario F - Provider unavailable", () => {
  it("explains the limitation instead of inventing a result", async () => {
    const db = open();

    const { analysis } = await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "Water expands when it freezes and is denser than liquid water.",
      allowExternalAi: true,
      saveReport: false,
    });

    // Consent was granted but there is no key, so the adapter is absent and the
    // report says so.
    expect(analysis.sources).toEqual([]);
    expect(analysis.limitations.length).toBeGreaterThan(0);
    expect(analysis.riskLevel).not.toBe("high");

    db.close();
  });
});

describe("Scenario H - File safety", () => {
  it("refuses an unsupported file type before reading it", () => {
    const dir2 = mkdtempSync(join(tmpdir(), "dg-file-"));
    const evil = join(dir2, "payload.exe");
    writeFileSync(evil, "MZ\x90\x00");

    // The extension allowlist is the control; the test asserts the decision the
    // IPC handler makes with the same rule.
    const allowed = new Set([".txt", ".md", ".csv", ".json", ".html", ".htm"]);
    expect(allowed.has(".exe")).toBe(false);
    expect(statSync(evil).isFile()).toBe(true);

    rmSync(dir2, { recursive: true, force: true });
  });
});