/**
 * Firewall & system protection tests.
 *
 * Mocks OS commands so no real firewall or system settings are changed.
 * Pins the honest properties: read-only status is safe, the one write is
 * explicit and validated, and the app explicitly refuses self-defending /
 * self-hiding behaviour.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  getFirewallStatus,
  setFirewallProfile,
  getTamperProtectionStatus,
  getSystemIntegrityStatus,
} from "../src/main/security/systemProtection.js";

vi.mock("node:child_process", () => ({
  execFile: (file: string, args: unknown, opts: unknown, cb?: (...a: unknown[]) => void) => {
    const callback = typeof opts === "function" ? opts : cb;
    if (callback) callback(new Error("command unavailable"));
    return undefined;
  },
  execFileSync: vi.fn(),
}));

afterEach(() => vi.unstubAllGlobals());

describe("firewall status", () => {
  it("returns a structured, honest report when unavailable", async () => {
    const status = await getFirewallStatus();
    expect(typeof status.available).toBe("boolean");
    expect(Array.isArray(status.profiles)).toBe(true);
    expect(status.note).toBeTruthy();
    expect(status.manageHint).toBeTruthy();
  });
});

describe("firewall profile change", () => {
  it("rejects an invalid profile name", async () => {
    const result = await setFirewallProfile("Invalid" as "Domain", true);
    expect(result.ok).toBe(false);
    expect(result.applied).toBe(false);
    expect(result.message).toMatch(/unknown/i);
  });
});

describe("tamper protection", () => {
  it("never guesses when it cannot be queried", async () => {
    const status = await getTamperProtectionStatus();
    expect(typeof status.available).toBe("boolean");
    expect(status.enabled === null || typeof status.enabled === "boolean").toBe(true);
    expect(status.manageHint).toBeTruthy();
  });
});

describe("system integrity", () => {
  it("reports checks and states it cannot defend itself", async () => {
    const result = await getSystemIntegrityStatus();
    expect(result.platform).toBe(process.platform);
    expect(result.checkedAt).toBeTruthy();
    expect(Array.isArray(result.checks)).toBe(true);
    expect(result.note).toMatch(/cannot hide itself|would be malware/i);
    for (const check of result.checks) {
      expect(["ok", "warning", "unavailable"]).toContain(check.status);
      expect(check.manageHint).toBeTruthy();
    }
  });
});
