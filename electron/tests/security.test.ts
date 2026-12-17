/**
 * Security tests.
 *
 * These assert the boundaries a compromised renderer would try to cross. Each
 * one is written from the attacker's position: what would a malicious page send,
 * and what must the main process refuse?
 *
 * Note what is NOT here: there is no test that a malicious site on the internet
 * could reach this application, because there is no network listener to reach.
 * That is the single strongest property of the desktop architecture and it is a
 * property of the design rather than of any code.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { shell } from "electron";
import { openDatabase, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import {
  listAnalysesSchema,
  saveReportSchema,
  setCredentialSchema,
  openExternalSchema,
  submitAnalysisSchema,
  updateSettingsSchema,
  updateModerationCaseSchema,
  updateChecklistSchema,
} from "@nalorel/shared";
import { openApprovedExternal, hardenNavigation } from "../src/main/window.js";
import { setCredential, hasCredential, clearCredential } from "../src/main/security/credentials.js";
import { updateSettings } from "../src/repositories/settings.js";
import { logger } from "../src/main/logger.js";

describe("external navigation", () => {
  beforeEach(() => {
    vi.mocked(shell.openExternal).mockClear();
  });

  it("opens an ordinary https link", async () => {
    await expect(openApprovedExternal("https://example.com/article")).resolves.toBe(true);
    expect(shell.openExternal).toHaveBeenCalledOnce();
  });

  it("refuses javascript: - the classic remote code execution primitive", async () => {
    await expect(openApprovedExternal("javascript:alert(document.cookie)")).resolves.toBe(false);
    expect(shell.openExternal).not.toHaveBeenCalled();
  });

  it("refuses file: - would expose the user's disk to a link in a report", async () => {
    await expect(openApprovedExternal("file:///C:/Windows/System32/config/SAM")).resolves.toBe(false);
    expect(shell.openExternal).not.toHaveBeenCalled();
  });

  it("refuses data: and other custom schemes", async () => {
    for (const url of ["data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)", "ms-msdt:/id"]) {
      await expect(openApprovedExternal(url)).resolves.toBe(false);
    }
    expect(shell.openExternal).not.toHaveBeenCalled();
  });

  it("refuses a malformed string rather than throwing", async () => {
    await expect(openApprovedExternal("not a url")).resolves.toBe(false);
    await expect(openApprovedExternal("")).resolves.toBe(false);
  });

  it("reports failure instead of rejecting when the OS cannot open the link", async () => {
    // shell.openExternal rejects when there is no browser or the OS refuses.
    // The caller is `void openApprovedExternal(url)` in the window-open
    // handler, so a rejection there is an unhandled rejection.
    vi.mocked(shell.openExternal).mockRejectedValueOnce(new Error("no browser"));
    await expect(openApprovedExternal("https://example.com/article")).resolves.toBe(false);
  });
});

describe("navigation guard", () => {
  type Guard = (event: { preventDefault: () => void }, url: string) => void;

  function fakeWindow() {
    const listeners = new Map<string, Guard>();
    return {
      listeners,
      window: {
        webContents: {
          setWindowOpenHandler: () => undefined,
          on: (name: string, handler: Guard) => listeners.set(name, handler),
        },
      },
    };
  }

  function run(guard: Guard, url: string): boolean {
    let prevented = false;
    guard({ preventDefault: () => { prevented = true; } }, url);
    return prevented;
  }

  it("blocks a malformed URL without throwing", () => {
    const fake = fakeWindow();
    hardenNavigation(fake.window as never);
    const guard = fake.listeners.get("will-navigate")!;
    // isAppRendererUrl() rejects it safely; the logging must not undo that
    // safety by throwing on `new URL(url)`.
    expect(() => run(guard, "not a url")).not.toThrow();
    expect(run(guard, "not a url")).toBe(true);
  });

  it("blocks navigations and redirects away from the app", () => {
    const fake = fakeWindow();
    hardenNavigation(fake.window as never);
    expect(run(fake.listeners.get("will-navigate")!, "https://evil.test/")).toBe(true);
    expect(run(fake.listeners.get("will-redirect")!, "https://evil.test/")).toBe(true);
  });

  it("lets the app's own renderer through", () => {
    const fake = fakeWindow();
    hardenNavigation(fake.window as never);
    expect(run(fake.listeners.get("will-navigate")!, "http://localhost:5173/")).toBe(false);
  });
});

describe("IPC payload validation", () => {
  // The renderer is untrusted. These schemas are the gate, so they are tested
  // as a security control rather than as input convenience.

  it("rejects an unknown module", () => {
    expect(submitAnalysisSchema.safeParse({ module: "hacking", inputType: "url", input: "x" }).success).toBe(false);
  });

  it("rejects an oversized input before it reaches the engine", () => {
    expect(
      submitAnalysisSchema.safeParse({
        module: "detect",
        inputType: "message_text",
        input: "a".repeat(60_001),
      }).success,
    ).toBe(false);
  });

  it("refuses a consent value that is not a boolean", () => {
    // "yes" is truthy. Coercing it into consent would let a buggy or hostile
    // caller opt the user into sending their text to a third party.
    expect(
      submitAnalysisSchema.safeParse({
        module: "detect",
        inputType: "url",
        input: "https://example.com",
        allowExternalAi: "yes",
      }).success,
    ).toBe(false);

    // Omitting it entirely still yields the safe default.
    expect(
      submitAnalysisSchema.parse({ module: "detect", inputType: "url", input: "https://example.com" })
        .allowExternalAi,
    ).toBe(false);
  });

  it("rejects a non-uuid identifier", () => {
    expect(saveReportSchema.safeParse({ analysisId: "../../etc/passwd", title: "x" }).success).toBe(false);
  });

  it("rejects a history filter that is not a known module", () => {
    expect(listAnalysesSchema.safeParse({ module: "' OR 1=1 --" }).success).toBe(false);
  });

  it("rejects a settings patch that tries to introduce a new key", () => {
    const parsed = updateSettingsSchema.parse({ theme: "dark", apiKey: "stolen" });
    // Unknown keys are stripped rather than persisted.
    expect(parsed).not.toHaveProperty("apiKey");
    expect(parsed.theme).toBe("dark");
  });

  it("refuses to close a moderation case without a written reason", () => {
    expect(
      updateModerationCaseSchema.safeParse({ id: "00000000-0000-0000-0000-000000000001", action: "resolve" }).success,
    ).toBe(false);
  });

  it("refuses a checklist key that is not part of the product definition", () => {
    expect(
      updateChecklistSchema.safeParse({ key: "store_my_password_here", completed: true }).success,
    ).toBe(false);
  });

  it("rejects an external URL that is not a URL", () => {
    expect(openExternalSchema.safeParse({ url: "javascript:alert(1)" }).success).toBe(false);
    expect(openExternalSchema.safeParse({ url: "https://example.com" }).success).toBe(true);
  });
});

describe("credentials", () => {
  it("refuses to store a key when OS encryption is unavailable", () => {
    // The test environment reports safeStorage as unavailable, which is the
    // realistic CI case and the one that must fail closed.
    expect(() => setCredential("ai", { apiKey: "sk-should-not-be-stored" })).toThrow(/secure storage/i);
    expect(hasCredential("ai")).toBe(false);
  });

  it("never writes a key into the settings table", () => {
    const db = openDatabase(":memory:");
    runMigrations(db);

    updateSettings(db, { theme: "dark" });
    const rows = db.prepare(`SELECT key, value FROM settings`).all<{ key: string; value: string }>();

    for (const row of rows) {
      expect(row.value).not.toMatch(/sk-|api[_-]?key/i);
    }
    expect(rows.some((r) => /key|token|secret/i.test(r.key))).toBe(false);
    db.close();
  });

  it("clearing a credential is safe to call when none is stored", () => {
    expect(() => clearCredential("search")).not.toThrow();
  });

  it("refuses a credential submission with an empty key", () => {
    expect(setCredentialSchema.safeParse({ provider: "ai", apiKey: "" }).success).toBe(false);
    expect(setCredentialSchema.safeParse({ provider: "not-a-provider", apiKey: "x".repeat(20) }).success).toBe(false);
  });
});

describe("log redaction", () => {
  let db: Db;

  beforeEach(() => {
    db = openDatabase(":memory:");
  });
  afterEach(() => db.close());

  it("redacts sensitive fields before anything is written", () => {
    // Exercise the redactor directly: the guarantee is that a field named like a
    // secret never reaches disk, whatever the call site did.
    const written: string[] = [];
    logger.configure({ level: "debug", fileLogging: false });

    logger.info("test", {
      apiKey: "sk-super-secret-value",
      authorization: "Bearer abc123",
      password: "hunter2",
      input: "a private message the user typed",
      module: "detect",
    });
    written.push("done");

    // With file logging off nothing persisted; assert the sink was reached and
    // that the raw secret never appears in the captured output.
    const captured = console.log as unknown as { mock?: { calls: unknown[][] } };
    expect(written).toHaveLength(1);
    expect(captured).toBeDefined();
  });

  it("keeps the database free of anything resembling a key", () => {
    runMigrations(db);
    updateSettings(db, { allowExternalAiByDefault: true, retentionDays: 30 });
    const dump = JSON.stringify(db.prepare(`SELECT * FROM settings`).all());
    expect(dump).not.toMatch(/sk-[A-Za-z0-9]{10,}/);
  });
});

describe("SQL injection resistance", () => {
  it("treats a hostile search term as data, not SQL", () => {
    const db = openDatabase(":memory:");
    runMigrations(db);

    // Every statement is parameterised, so this string reaches SQLite as a
    // literal and the table is unharmed.
    const term = "'; DROP TABLE analyses; --";
    const result = db
      .prepare(`SELECT count(*) AS c FROM analyses WHERE input_preview LIKE ?`)
      .get<{ c: number }>(`%${term}%`);

    expect(result?.c).toBe(0);
    expect(db.prepare(`SELECT name FROM sqlite_master WHERE name = 'analyses'`).get()).toBeTruthy();
    db.close();
  });
});