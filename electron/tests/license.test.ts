/**
 * Licensing tests.
 *
 * The behaviour this suite used to cover - signature verification, trial
 * expiry, checkout - has been removed along with billing. What remains is a
 * single function that reports a fixed state.
 *
 * That sounds too simple to need a test, which is exactly why it has one. The
 * invariant worth protecting is that Digital Guardian cannot lock anybody out:
 *
 *   - `active` is always true
 *   - there is no code path that returns false
 *   - nothing on disk, in the environment, or in the clock can change it
 *
 * A digital safety tool that stops working when a server is unreachable, or
 * when a payment fails, would be worse than no tool at all - and the people
 * who most need it are the least able to pay. If someone reintroduces a paid
 * tier later, these tests are the thing that should make them think hard
 * about it.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setAppDataRoot } from "../src/main/paths.js";

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "nalorel-free-"));
  setAppDataRoot(root);
  delete process.env.DG_PAID_TIER;
  delete process.env.DG_TEST_SECURE_STORAGE;
});

afterEach(() => {
  setAppDataRoot(null);
  delete process.env.DG_PAID_TIER;
  delete process.env.DG_TEST_SECURE_STORAGE;
  rmSync(root, { recursive: true, force: true });
});

async function load() {
  return import("../src/main/security/license.js");
}

describe("access is never restricted", () => {
  it("always reports itself active", async () => {
    const { licenseStatus } = await load();
    expect(licenseStatus().active).toBe(true);
  });

  it("reports the same state however many times it is asked", async () => {
    const { licenseStatus } = await load();

    // No clock, no disk read, no network. Ten calls must be ten identical
    // answers, or something has reintroduced state.
    const answers = Array.from({ length: 10 }, () => licenseStatus());
    for (const answer of answers) {
      expect(answer).toEqual(answers[0]);
    }
  });

  it("is unaffected by a licensing environment that would previously have expired", async () => {
    const { licenseStatus } = await load();

    // These are the variables that used to start a trial clock, point at a
    // licence server, or supply a signing key. Any of them being present or
    // absent must make no difference whatsoever.
    const before = licenseStatus();

    process.env.NALOREL_LICENSE_SERVER_URL = "https://licence.invalid";
    process.env.NALOREL_LICENSE_PUBKEY = "irrelevant";
    const withEnv = licenseStatus();

    delete process.env.NALOREL_LICENSE_SERVER_URL;
    delete process.env.NALOREL_LICENSE_PUBKEY;
    const withoutEnv = licenseStatus();

    expect(withEnv).toEqual(before);
    expect(withoutEnv).toEqual(before);
    expect(licenseStatus().active).toBe(true);
  });

  it("reports nothing to count down to", async () => {
    const { licenseStatus } = await load();
    const status = licenseStatus();

    // No trial means no expiry date and no days remaining. Reporting a number
    // here would put a countdown on screen for a limit that does not exist.
    expect(status.expiresAt).toBeNull();
    expect(status.daysRemaining).toBeNull();
  });

  it("reports no reason for restriction", async () => {
    const { licenseStatus } = await load();
    expect(licenseStatus().reason).toBeNull();
  });

  it("has no payment provider configured", async () => {
    const { licenseStatus } = await load();
    expect(licenseStatus().billingConfigured).toBe(false);
    expect(licenseStatus().verificationReachable).toBe(false);
  });
});

describe("paid features are gated", () => {
  it("are off by default - the free tier has no paid features", async () => {
    const { tierAllowsPaidFeatures } = await load();
    expect(tierAllowsPaidFeatures()).toBe(false);
  });

  it("can be enabled with DG_PAID_TIER=true", async () => {
    const { tierAllowsPaidFeatures } = await load();
    const before = tierAllowsPaidFeatures();
    process.env.DG_PAID_TIER = "true";
    const withEnv = tierAllowsPaidFeatures();
    delete process.env.DG_PAID_TIER;
    const withoutEnv = tierAllowsPaidFeatures();

    // Enabling the env var flips the answer; removing it restores the default.
    expect(withEnv).toBe(true);
    expect(withoutEnv).toBe(false);
    expect(withoutEnv).toBe(before);
  });
});

describe("coupon simulation", () => {
  it("activates the paid tier with the shivang code", async () => {
    process.env.DG_TEST_SECURE_STORAGE = "1";
    const { redeemCoupon, tierAllowsPaidFeatures, __resetLicenseCache } = await load();
    __resetLicenseCache();

    const result = redeemCoupon("shivang");
    expect(result.ok).toBe(true);
    expect(result.message).toMatch(/full access/i);
    expect(result.status.tier).toBe("supporter");
    expect(result.status.source).toBe("coupon");
    expect(result.status.couponCode).toBe("shivang");
    expect(result.status.simulation).toBe(true);
    expect(tierAllowsPaidFeatures()).toBe(true);
  });

  it("accepts the code case-insensitively and trims whitespace", async () => {
    process.env.DG_TEST_SECURE_STORAGE = "1";
    const { redeemCoupon, __resetLicenseCache } = await load();
    __resetLicenseCache();
    expect(redeemCoupon("  SHIVANG  ").ok).toBe(true);
  });

  it("refuses an unknown code without changing state", async () => {
    process.env.DG_TEST_SECURE_STORAGE = "1";
    const { redeemCoupon, tierAllowsPaidFeatures, __resetLicenseCache } = await load();
    __resetLicenseCache();

    const result = redeemCoupon("not-a-real-code");
    expect(result.ok).toBe(false);
    expect(result.message).toMatch(/not recognised/i);
    expect(tierAllowsPaidFeatures()).toBe(false);
  });

  it("persists the activation across a cache reset", async () => {
    process.env.DG_TEST_SECURE_STORAGE = "1";
    const { redeemCoupon, tierAllowsPaidFeatures, __resetLicenseCache } = await load();
    __resetLicenseCache();
    redeemCoupon("shivang");
    __resetLicenseCache();
    expect(tierAllowsPaidFeatures()).toBe(true);
  });

  it("clearLicense removes the stored activation", async () => {
    process.env.DG_TEST_SECURE_STORAGE = "1";
    const { redeemCoupon, clearLicense, tierAllowsPaidFeatures, __resetLicenseCache } = await load();
    __resetLicenseCache();
    redeemCoupon("shivang");
    expect(tierAllowsPaidFeatures()).toBe(true);
    clearLicense();
    __resetLicenseCache();
    expect(tierAllowsPaidFeatures()).toBe(false);
  });
});

describe("clearing a licence", () => {
  it("is safe to call, repeatedly, when nothing is stored", async () => {
    const { clearLicense, licenseStatus } = await load();

    expect(() => clearLicense()).not.toThrow();
    expect(() => clearLicense()).not.toThrow();

    // A failure here would look to the user like they had broken their own
    // installation, so it must never be able to fail.
    expect(licenseStatus().active).toBe(true);
  });
});