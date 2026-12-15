/**
 * Electron API doubles for the test environment.
 *
 * The modules under test import `electron` at module load. Rather than mock
 * each import site, one global mock stands in for the runtime.
 *
 * `safeStorage` deliberately reports encryption UNAVAILABLE here. That is both
 * the realistic CI situation and the case that matters most to test: the
 * credential store must refuse to store a key rather than silently writing it
 * in plaintext.
 */

import { vi } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const testRoot = mkdtempSync(join(tmpdir(), "dg-test-"));

vi.mock("electron", () => ({
  app: {
    getPath: (name: string) => join(testRoot, name === "userData" ? "" : name),
    getAppPath: () => testRoot,
    getVersion: () => "0.1.0-test",
    isPackaged: false,
  },
  safeStorage: {
    // Reports UNAVAILABLE by default, which is the realistic CI situation and
    // the case that must fail closed - a credential or licence must never be
    // written in plaintext just because the keyring is missing.
    //
    // A test that needs to exercise the happy path sets
    // DG_TEST_SECURE_STORAGE=1, which mirrors a real desktop.
    isEncryptionAvailable: () => process.env.DG_TEST_SECURE_STORAGE === "1",
    encryptString: (plain: string) => Buffer.from(plain, "utf8"),
    decryptString: (blob: Buffer) => blob.toString("utf8"),
  },
  ipcMain: { handle: vi.fn(), removeHandler: vi.fn() },
  shell: { openExternal: vi.fn(async () => undefined) },
  dialog: {
    showOpenDialog: vi.fn(async () => ({ canceled: true, filePaths: [] })),
    showSaveDialog: vi.fn(async () => ({ canceled: true, filePath: undefined })),
    showErrorBox: vi.fn(),
  },
  BrowserWindow: class {
    static getAllWindows() {
      return [];
    }
  },
  Menu: { setApplicationMenu: vi.fn() },
}));

export { testRoot };