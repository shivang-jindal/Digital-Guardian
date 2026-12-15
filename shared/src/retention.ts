/**
 * Retention rules.
 *
 * Sensitive inputs (scam messages, flagged content, uploaded media) are the
 * highest-risk data the product holds, so their lifetime is defined in one
 * place and covered by unit tests rather than scattered across route handlers.
 *
 * Principle: the shortest defensible lifetime wins.
 */

import type { Module, PlanId } from "./enums";
import { planFor } from "./plans";

/** Baseline retention per module, before the plan override is applied. */
export const BASE_RETENTION_DAYS: Record<Module, number> = {
  verify: 30,
  detect: 30,
  protect: 30,
  // Moderation content can be about identifiable people, so it expires first.
  moderate: 14,
};

/** Uploaded binaries (message screenshots, media) are deleted much sooner. */
export const UPLOAD_RETENTION_DAYS = 7;

export interface RetentionPolicy {
  analysisDays: number;
  uploadDays: number;
}

export function retentionFor(module: Module, planId: PlanId | null | undefined): RetentionPolicy {
  const plan = planFor(planId);
  const analysisDays = Math.min(BASE_RETENTION_DAYS[module], plan.limits.retentionDays);
  return {
    analysisDays,
    uploadDays: Math.min(UPLOAD_RETENTION_DAYS, analysisDays),
  };
}

export function addDays(from: Date, days: number): Date {
  const next = new Date(from.getTime());
  next.setUTCDate(next.getUTCDate() + days);
  return next;
}

export function isExpired(expiresAt: Date | string | null, now: Date = new Date()): boolean {
  if (!expiresAt) return false;
  const at = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
  if (Number.isNaN(at.getTime())) return true;
  return at.getTime() <= now.getTime();
}

/** Days remaining, floored at 0. Used for "expires in N days" copy. */
export function daysUntil(expiresAt: Date | string, now: Date = new Date()): number {
  const at = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
  const ms = at.getTime() - now.getTime();
  if (ms <= 0) return 0;
  return Math.floor(ms / 86_400_000);
}
