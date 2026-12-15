/**
 * Security hardening + quiet mode tests.
 *
 * Mocks the OS commands so no real firewall/Defender changes are made.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";
import {
  runSecurityAudit,
  applyHardening,
  getQuietMode,
  setQuietMode,
  __resetQuietCache,
} from "../src/main/security/securityHardening.js";

vi.mock("node:child_process", () => ({
  execFile: (file: string, args: unknown, opts: unknown, cb?: (...a: unknown[]) => void) => {
    const callback = typeof opts === "function" ? opts : cb;
    if (callback) callback(new Error("command unavailable"));
    return undefined;
  },
  execFileSync: vi.fn(),
}));

let root: string;
let saved: string | undefined;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "dg-hardening-"));
  setAppDataRoot(root);
  saved = process.env.DG_TEST_SECURE_STORAGE;
  process.env.DG_TEST_SECURE_STORAGE = "1";
  __resetQuietCache();
});

afterEach(() => {
  __resetQuietCache();
  setAppDataRoot(null);
  if (saved === undefined) delete process.env.DG_TEST_SECURE_STORAGE;
  else process.env.DG_TEST_SECURE_STORAGE = saved;
  vi.unstubAllGlobals();
  rmSync(root, { recursive: true, force: true });
});

describe("security hardening audit", () => {
  it("returns a structured report without applying anything", async () => {
    const audit = await runSecurityAudit();
    expect(audit.checkedAt).toBeTruthy();
    expect(audit.platform).toBe(process.platform);
    expect(Array.isArray(audit.findings)).toBe(true);
    expect(typeof audit.openCount).toBe("number");
    expect(audit.limitations.length).toBeGreaterThan(0);
    expect(audit.limitations.some((l) => /read-only|nothing is changed/i.test(l))).toBe(true);
  });

  it("fails closed on an unknown action", async () => {
    const result = await applyHardening("not-a-real-action");
    expect(result.ok).toBe(false);
    expect(result.applied).toBe(false);
    expect(result.message).toMatch(/unknown|not applicable/i);
  });
});

describe("quiet mode (shut up)", () => {
  it("starts disabled", () => {
    expect(getQuietMode().enabled).toBe(false);
  });

  it("can be enabled and disabled, and persists across a cache reset", () => {
    setQuietMode(true);
    expect(getQuietMode().enabled).toBe(true);
    __resetQuietCache();
    expect(getQuietMode().enabled).toBe(true);
    const off = setQuietMode(false);
    expect(off.enabled).toBe(false);
    expect(off.message).toMatch(/all alerts/i);
    __resetQuietCache();
    expect(getQuietMode().enabled).toBe(false);
  });
});
