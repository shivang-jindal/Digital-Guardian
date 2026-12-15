/**
 * Licensing and entitlements.
 *
 * ---------------------------------------------------------------------------
 * FREE TIER BY DEFAULT, PAID TIER OPTIONAL
 *
 * Digital Guardian is free software: every existing feature works without an
 * account, without payment and without any time limit. `licenseStatus().active`
 * is always true and nothing can lock a user out of the free tier.
 *
 * A paid tier exists for premium functionality - leaked password checks, photo
 * metadata scrubbing, password and passphrase generation, QR code safety
 * checking, and an encrypted vault - plus automation features. Those features
 * are gated behind `tierAllowsPaidFeatures()` and are unavailable on the free
 * tier. The free tier is unchanged: no countdown, no countdown UI, no lockout.
 *
 * ---------------------------------------------------------------------------
 * PAYMENT IS NOT WIRED UP YET - COUPON SIMULATION
 *
 * No billing provider is configured and no payment is collected. In its place
 * is a simulation: a coupon code can be redeemed to activate the paid tier
 * exactly as a real purchase would. The code `shivang` grants full access.
 * Redeemed codes are stored encrypted in the OS credential store, so the
 * activation survives a restart. The architecture leaves a clean seam for a
 * real payment provider later (see the `source: "payment"` status value) - all
 * that changes is how the entitlement is obtained, not how it is enforced.
 *
 * In development/CI, `DG_PAID_TIER=true` also enables paid features without a
 * coupon. In production builds that variable is unset.
 *
 * ---------------------------------------------------------------------------
 * THE INVARIANT
 *
 * `licenseStatus().active` is always true, and there is no code path that can
 * return false, no clock that can run out, and no network call that can fail
 * into a lockout. A digital safety tool that stops working when a server is
 * unreachable, or when a payment fails, would be a worse product than no tool
 * at all - and the people who most need it are the least able to pay.
 * ---------------------------------------------------------------------------
 */

import { existsSync, readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { safeStorage } from "electron";
import type { LicenseStatus, RedeemCouponResult } from "@nalorel/shared";
import { licensePath } from "../paths.js";
import { logger } from "../logger.js";

interface StoredEntitlement {
  couponCode: string;
  activatedAt: string;
  simulation: boolean;
}

/**
 * Coupon codes recognised by the simulation. Normalised to lowercase.
 * `shivang` is the full-access code requested for the project author.
 */
const COUPON_CODES: Readonly<Record<string, { label: string; fullAccess: boolean }>> = {
  shivang: { label: "Shivang — full access", fullAccess: true },
};

let cache: StoredEntitlement | null = null;
let loaded = false;

function secureStorageAvailable(): boolean {
  try {
    return safeStorage.isEncryptionAvailable();
  } catch {
    return false;
  }
}

function load(): StoredEntitlement | null {
  if (loaded) return cache;
  loaded = true;
  const file = licensePath();
  if (!existsSync(file)) return null;
  try {
    if (!secureStorageAvailable()) {
      logger.warn("licence file present but OS encryption is unavailable");
      return null;
    }
    const blob = readFileSync(file);
    cache = JSON.parse(safeStorage.decryptString(blob)) as StoredEntitlement;
    // Ignore a stored code that is no longer recognised.
    if (!cache || !COUPON_CODES[cache.couponCode]) cache = null;
    return cache;
  } catch (err) {
    logger.error("could not read licence store", { error: err instanceof Error ? err.message : String(err) });
    cache = null;
    return null;
  }
}

function persist(entitlement: StoredEntitlement | null): void {
  cache = entitlement;
  loaded = true;
  const file = licensePath();
  if (!entitlement) {
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  const encrypted = safeStorage.encryptString(JSON.stringify(entitlement));
  writeFileSync(file, encrypted, { mode: 0o600 });
}

/**
 * Redeem a coupon code. Unknown codes are refused without changing state.
 * Returns a fresh license status so the UI can update immediately.
 */
export function redeemCoupon(rawCode: string): RedeemCouponResult {
  const code = rawCode.trim().toLowerCase();
  const coupon = COUPON_CODES[code];
  if (!coupon) {
    return { ok: false, message: "That code was not recognised.", status: licenseStatus() };
  }
  const entitlement: StoredEntitlement = {
    couponCode: code,
    activatedAt: new Date().toISOString(),
    simulation: true,
  };
  persist(entitlement);
  logger.info("coupon redeemed", { code, fullAccess: coupon.fullAccess });
  return {
    ok: true,
    message: `${coupon.label} activated. Paid features are now available.`,
    status: licenseStatus(),
  };
}

/**
 * Report the licence state. Always active; `tier` and the extra fields describe
 * how (or whether) the paid tier was activated.
 */
export function licenseStatus(): LicenseStatus {
  const entitlement = load();
  const envEnabled = process.env.DG_PAID_TIER === "true";
  const paid = envEnabled || Boolean(entitlement && COUPON_CODES[entitlement.couponCode]?.fullAccess);

  let source: LicenseStatus["source"] = "free";
  let couponCode: string | null = null;
  let simulation = false;
  if (envEnabled) {
    source = "env";
  } else if (entitlement) {
    source = "coupon";
    couponCode = entitlement.couponCode;
    simulation = entitlement.simulation;
  }

  return {
    tier: paid ? "supporter" : "standard",
    plan: paid ? "supporter" : null,
    expiresAt: null,
    daysRemaining: null,
    active: true,
    reason: null,
    billingConfigured: false,
    verificationReachable: false,
    source,
    couponCode,
    simulation,
  };
}

/**
 * Whether the paid features are reachable. True when a coupon was redeemed or
 * the dev env flag is set. There is deliberately no branch that can lock a user
 * out of the free tier - paid features are simply unavailable otherwise.
 */
export function tierAllowsPaidFeatures(): boolean {
  if (process.env.DG_PAID_TIER === "true") return true;
  const entitlement = load();
  return Boolean(entitlement && COUPON_CODES[entitlement.couponCode]?.fullAccess);
}

/**
 * Reset any stored entitlement (reinstall-and-start-clean path).
 */
export function clearLicense(): void {
  persist(null);
}

/** Test seam. */
export function __resetLicenseCache(): void {
  cache = null;
  loaded = false;
}
