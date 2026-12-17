/**
 * File selection and path consent.
 *
 * Two properties are tested here, because both are invisible from the UI when
 * they break in the "safe" direction and dangerous when they break the other:
 *
 *   - `file:select` is the consent boundary. The renderer may only later read,
 *     shred, quarantine or hash a path the user actually chose in an OS dialog.
 *   - the options the renderer sends (a byte limit, "I want a folder") must be
 *     honoured rather than silently reinterpreted. `maxBytes: 0` means "no
 *     limit" in the caller, and a directory request must open a directory
 *     dialog - otherwise the scheduled-scan folder can never be picked.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dialog, ipcMain } from "electron";
import { IPC } from "@nalorel/shared";
import { registerIpcHandlers } from "../src/main/ipc.js";
import { openDatabase, setDb, type Db } from "../src/database/connection.js";
import { runMigrations } from "../src/database/migrate.js";
import { buildSession, storeSession } from "../src/main/security/auth.js";
import { setAppDataRoot } from "../src/main/paths.js";

type Handler = (event: unknown, payload: unknown) => Promise<unknown>;

let db: Db;
let root: string;
let handlers: Map<string, Handler>;
let savedSecureStorage: string | undefined;

/** Production loads file://, so this is a frame the application trusts. */
const trustedFrame = { senderFrame: { url: "file:///app/index.html" } };

function handlerFor(channel: string): Handler {
  const handler = handlers.get(channel);
  if (!handler) throw new Error(`no handler was registered for ${channel}`);
  return handler;
}

function isEnvelope(value: unknown): value is { __error: true; code: string; message: string } {
  return typeof value === "object" && value !== null && "__error" in value;
}

function codeOf(value: unknown): string | null {
  return isEnvelope(value) ? value.code : null;
}

function signInForTest(): void {
  storeSession(
    buildSession({
      sub: "google-sub-for-tests",
      email: "person@example.test",
      email_verified: true,
      name: "Test Person",
      exp: Math.floor(Date.now() / 1000) + 3_600,
    }),
  );
}

/** Make the next open dialog return `path` as if the user had chosen it. */
function dialogWillReturn(path: string): void {
  vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({
    canceled: false,
    filePaths: [path],
  } as Awaited<ReturnType<typeof dialog.showOpenDialog>>);
}

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-files-"));
  setAppDataRoot(root);

  savedSecureStorage = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";

  db = openDatabase(":memory:");
  runMigrations(db);
  setDb(db);

  vi.mocked(ipcMain.handle).mockClear();
  vi.mocked(dialog.showOpenDialog).mockClear();
  vi.mocked(dialog.showSaveDialog).mockClear();
  registerIpcHandlers();
  handlers = new Map(
    vi.mocked(ipcMain.handle).mock.calls.map(([channel, handler]) => [channel as string, handler as Handler]),
  );
});

afterEach(() => {
  setDb(null);
  db.close();
  setAppDataRoot(null);
  if (savedSecureStorage === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = savedSecureStorage;
  rmSync(root, { recursive: true, force: true });
});

describe("file selection options", () => {
  it("accepts maxBytes 0 as 'no limit'", async () => {
    signInForTest();
    // The Scan page passes 0 for scan, shred and quarantine-restore targets.
    // Rejecting it made every one of those pickers fail with a validation
    // error, which the user saw as a dead button.
    const result = await handlerFor(IPC.fileSelect)(trustedFrame, { accept: ["*"], maxBytes: 0 });
    expect(codeOf(result)).toBeNull();
  });

  it("opens a directory picker when the caller asks for a directory", async () => {
    signInForTest();
    await handlerFor(IPC.fileSelect)(trustedFrame, { accept: ["dir"], maxBytes: 0 });
    expect(dialog.showOpenDialog).toHaveBeenCalledWith(
      expect.objectContaining({ properties: ["openDirectory"] }),
    );
  });

  it("still opens a file picker for ordinary selections", async () => {
    signInForTest();
    await handlerFor(IPC.fileSelect)(trustedFrame, { accept: [".txt"], maxBytes: 1_000 });
    expect(dialog.showOpenDialog).toHaveBeenCalledWith(expect.objectContaining({ properties: ["openFile"] }));
  });
});

describe("path consent", () => {
  it("refuses a file reputation check for a path the user never chose", async () => {
    signInForTest();
    const result = await handlerFor(IPC.securityFileReputation)(trustedFrame, {
      path: join(root, "never-chosen.txt"),
    });
    expect(codeOf(result)).toBe("forbidden");
  });

  it("allows the reputation check for a path chosen through the dialog", async () => {
    signInForTest();
    const file = join(root, "chosen.txt");
    writeFileSync(file, "hello");
    dialogWillReturn(file);

    await handlerFor(IPC.fileSelect)(trustedFrame, { accept: ["*"], maxBytes: 0 });
    const result = await handlerFor(IPC.securityFileReputation)(trustedFrame, { path: file });
    expect(codeOf(result)).toBeNull();
  });

  it("restores a quarantined file to a path chosen in the save dialog", async () => {
    signInForTest();
    mkdirSync(join(root, "quarantine"), { recursive: true });
    writeFileSync(join(root, "quarantine", "abc-item.bin.quarantined"), "suspicious bytes");

    const destination = join(root, "restored-file.bin");
    vi.mocked(dialog.showSaveDialog).mockResolvedValueOnce({
      canceled: false,
      filePath: destination,
    } as Awaited<ReturnType<typeof dialog.showSaveDialog>>);

    const result = await handlerFor(IPC.scanQuarantineRestore)(trustedFrame, {
      name: "abc-item.bin.quarantined",
    });

    expect(codeOf(result)).toBeNull();
    expect(result).toMatchObject({ ok: true });
    expect(existsSync(destination)).toBe(true);
  });

  it("offers the original file name and reports a cancelled restore", async () => {
    signInForTest();
    mkdirSync(join(root, "quarantine"), { recursive: true });
    writeFileSync(join(root, "quarantine", "0123456789abcdef-report.pdf.quarantined"), "bytes");
    vi.mocked(dialog.showSaveDialog).mockResolvedValueOnce({
      canceled: true,
      filePath: "",
    } as Awaited<ReturnType<typeof dialog.showSaveDialog>>);

    const result = await handlerFor(IPC.scanQuarantineRestore)(trustedFrame, {
      name: "0123456789abcdef-report.pdf.quarantined",
    });

    expect(dialog.showSaveDialog).toHaveBeenCalledWith(expect.objectContaining({ defaultPath: "report.pdf" }));
    expect(result).toMatchObject({ ok: false });
    expect(existsSync(join(root, "quarantine", "0123456789abcdef-report.pdf.quarantined"))).toBe(true);
  });

  it("ignores a renderer-supplied destination - only the dialog decides", async () => {
    signInForTest();
    mkdirSync(join(root, "quarantine"), { recursive: true });
    writeFileSync(join(root, "quarantine", "abc-item.quarantined"), "suspicious bytes");
    const hostile = join(root, "Startup", "run.exe");

    vi.mocked(dialog.showSaveDialog).mockResolvedValueOnce({
      canceled: true,
      filePath: "",
    } as Awaited<ReturnType<typeof dialog.showSaveDialog>>);

    await handlerFor(IPC.scanQuarantineRestore)(trustedFrame, {
      name: "abc-item.quarantined",
      originalPath: hostile,
    });

    expect(existsSync(hostile)).toBe(false);
  });
});
