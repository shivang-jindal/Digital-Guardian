/**
 * Antivirus suite tests.
 *
 * The suite orchestrates the real engine; it is not one. The engine module is
 * mocked so tests NEVER start a real OS scan or signature update. These tests
 * pin the honest properties: no engine means no scan and a clear reason, state
 * is reported rather than guessed, and full-scan start is fire-and-forget.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";

// Mock child_process so no real PowerShell / clamscan command ever runs.
// execFile must use Node's callback convention because the module promisifies it.
const mockExec = vi.fn();
vi.mock("node:child_process", () => ({
  execFile: (file: string, args: unknown, opts: unknown, cb?: (...a: unknown[]) => void) => {
    const callback = typeof opts === "function" ? opts : cb;
    // Fail every command (no engine available in tests).
    if (callback) callback(new Error("command unavailable"));
    return undefined;
  },
  execFileSync: vi.fn(),
}));

// Mock the engine so no real PowerShell / clamscan command ever runs.
const mockStatus = vi.fn();
const mockProducts = vi.fn();
const mockScanPaths = vi.fn();

vi.mock("../src/main/scan/engine.js", () => ({
  engineStatus: (...args: unknown[]) => mockStatus(...args),
  listSecurityProducts: (...args: unknown[]) => mockProducts(...args),
  scanPaths: (...args: unknown[]) => mockScanPaths(...args),
  describeError: (e: unknown) => (e instanceof Error ? e.message : String(e)),
}));

// Import AFTER the mock is registered (hoisted vi.mock applies regardless).
import {
  getAntivirusOverview,
  getFullScanStatus,
  getProtectionEvents,
  startFullSystemScan,
  updateSignatures,
  getThreatHistory,
} from "../src/main/scan/antivirus.js";

const UNAVAILABLE = {
  kind: "unavailable",
  name: "ClamAV",
  available: false,
  reason: "ClamAV is not installed.",
  realTimeProtection: null,
  signatureAgeDays: null,
  realTimeScanningAvailable: false,
  realTimeScanningReason: "no driver",
};

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-av-"));
  setAppDataRoot(root);
  mockExec.mockReset();
  mockStatus.mockReset().mockResolvedValue({ ...UNAVAILABLE });
  mockProducts.mockReset().mockResolvedValue({ products: [], available: true, note: "test" });
  mockScanPaths.mockReset().mockResolvedValue({
    verdict: "clean", engine: "clamav", scanned: 0, threats: [], durationMs: 0, message: "test", quarantined: [],
  });
});

afterEach(() => {
  setAppDataRoot(null);
  rmSync(root, { recursive: true, force: true });
});

describe("antivirus overview", () => {
  it("reports no engine honestly and asserts no protection", async () => {
    const overview = await getAntivirusOverview();
    expect(overview.available).toBe(false);
    expect(overview.available).toBe(false);
    expect(overview.realTimeProtection).toBe(null);
    expect(overview.note).toMatch(/not an antivirus engine/i);
    expect(overview.recentThreats).toEqual([]);
  });

  it("reports a real engine's state when present", async () => {
    mockStatus.mockResolvedValue({
      kind: "defender",
      name: "Microsoft Defender",
      available: true,
      reason: null,
      realTimeProtection: true,
      signatureAgeDays: 1,
      realTimeScanningAvailable: false,
      realTimeScanningReason: "no driver",
    });
    const overview = await getAntivirusOverview();
    expect(overview.available).toBe(true);
    expect(overview.engine).toBe("defender");
    expect(overview.realTimeProtection).toBe(true);
    expect(overview.signatureAgeDays).toBe(1);
  });
});

describe("full system scan", () => {
  it("refuses to start when no engine is available", async () => {
    const result = await startFullSystemScan();
    expect(result.started).toBe(false);
    expect(result.engine).toBe("unavailable");
    expect(result.message).toMatch(/not installed|no antivirus engine|unavailable/i);
  });

  it("exposes a bounded status object", () => {
    const status = getFullScanStatus();
    expect(["idle", "running", "completed", "error"]).toContain(status.state);
    expect(typeof status.threatsFound).toBe("number");
  });
});

describe("threat history", () => {
  it("is empty when no engine is available", async () => {
    const history = await getThreatHistory();
    expect(history.available).toBe(false);
    expect(history.records).toEqual([]);
    expect(history.note).toMatch(/no antivirus engine|not installed|unavailable/i);
  });
});

describe("signature updates", () => {
  it("fails closed when no engine is available", async () => {
    const result = await updateSignatures();
    expect(result.ok).toBe(false);
    expect(result.engine).toBe("unavailable");
    expect(result.message).toMatch(/not installed|no engine|unavailable/i);
  });
});

describe("protection monitor", () => {
  it("exposes a bounded event list", () => {
    const events = getProtectionEvents();
    expect(Array.isArray(events)).toBe(true);
    expect(events.length).toBeLessThanOrEqual(50);
  });
});
