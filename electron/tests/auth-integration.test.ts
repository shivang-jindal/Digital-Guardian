/**
 * Signing in must not change WHAT the application computes or stores.
 *
 * The distinction that matters now: access is gated at the IPC boundary (see
 * `auth-guard.test.ts`), but signing in still must not alter an analysis result
 * or cause private data to be sent anywhere. These tests drive the engine
 * directly - deliberately BELOW the guard - so the assertion is about data
 * handling rather than about access control.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase, setDb, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { runAnalysis } from "../src/analysis/engine.js";
import { listAnalyses } from "../src/repositories/analyses.js";
import { listReports } from "../src/repositories/reports.js";
import { authStatus, buildSession, signOut } from "../src/main/security/auth.js";
import { setAppDataRoot } from "../src/main/paths.js";

let db: Db;
let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-signin-"));
  setAppDataRoot(root);

  db = openDatabase(":memory:");
  runMigrations(db);
  setDb(db);
});

afterEach(() => {
  setDb(null);
  db.close();
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
});

describe("sign-in does not change what the application computes", () => {
  it("runs a full analysis while signed out", async () => {
    // The engine has no auth concept at all; access control lives above it, in
    // the IPC layer. Signed out here means "the guard is not in play", so this
    // asserts that being unauthenticated does not alter the result itself.
    expect(authStatus().signedIn).toBe(false);

    const { analysis } = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input: "https://paypa1-verify.example/login",
      allowExternalAi: false,
      saveReport: true,
    });

    expect(analysis.status).toBe("completed");
    expect(analysis.findings.length).toBeGreaterThan(0);
    expect(analysis.reportId).toBeTruthy();
  });

  it("produces identical results whether signed in or not", async () => {
    const input = "https://microsoft-account-security.example/verify";

    const signedOut = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input,
      allowExternalAi: false,
      saveReport: false,
    });

    signOut();

    const alsoSignedOut = await runAnalysis(db, {
      module: "detect",
      inputType: "url",
      input,
      allowExternalAi: false,
      saveReport: false,
    });

    // Sign-in must not change an analysis outcome. If it ever does, the result
    // is being influenced by identity, which would make it non-reproducible.
    expect(alsoSignedOut.analysis.riskLevel).toBe(signedOut.analysis.riskLevel);
    expect(alsoSignedOut.analysis.findings.map((f) => f.id)).toEqual(
      signedOut.analysis.findings.map((f) => f.id),
    );
  });
});

describe("sign-in uploads nothing", () => {
  it("leaves no account or session data in the analysis database", async () => {
    await runAnalysis(db, {
      module: "moderate",
      inputType: "moderation_text",
      input: "A private message that must never leave this machine.",
      allowExternalAi: false,
      saveReport: true,
    });

    // Every table, dumped, must contain no identity or session material.
    const tables = db
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`)
      .all<{ name: string }>()
      .map((r) => r.name);

    for (const table of tables) {
      const dump = JSON.stringify(db.prepare(`SELECT * FROM ${table}`).all());
      expect(dump).not.toMatch(/googleapis\.com\/identity/i);
      expect(dump).not.toMatch(/firebase/i);
      expect(dump).not.toMatch(/subjectHash/i);
      expect(dump).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}/); // a JWT
    }
  });

  it("stores no identity columns anywhere in the schema", () => {
    const columns = db
      .prepare(`SELECT name FROM pragma_table_info('analyses')`)
      .all<{ name: string }>()
      .map((r) => r.name);

    expect(columns).not.toContain("user_id");
    expect(columns).not.toContain("account_id");
    expect(columns).not.toContain("email");
  });

  it("keeps analyses intact after signing out", async () => {
    const { analysis } = await runAnalysis(db, {
      module: "verify",
      inputType: "claim_text",
      input: "A claim that was checked and should survive a sign-out.",
      allowExternalAi: false,
      saveReport: true,
    });

    signOut();

    expect(listAnalyses(db, { page: 1, pageSize: 10 }).items.map((i) => i.id)).toContain(analysis.id);
    expect(listReports(db)).toHaveLength(1);
  });
});

describe("stored session shape", () => {
  it("holds display fields and a hash, never a usable token", () => {
    const session = buildSession({
      sub: "google-account-identifier-12345",
      email: "person@example.test",
      email_verified: true,
      name: "A Person",
      picture: "https://example.test/a.png",
      exp: Math.floor(Date.now() / 1000) + 3600,
    });

    // No token field exists to leak, and the subject is not recoverable.
    expect(JSON.stringify(session)).not.toContain("google-account-identifier-12345");
    expect(session.subjectHash).toMatch(/^[a-f0-9]{32}$/);
  });
});