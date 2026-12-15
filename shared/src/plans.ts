/**
 * Subscription plans and usage accounting.
 *
 * Entitlements are computed on the server from the subscription row. The client
 * may read the resulting numbers for display, but a client-supplied plan is
 * never trusted for an authorization decision.
 */

import type { Module, PlanId } from "./enums";

export interface PlanLimits {
  /** Analyses allowed per calendar month, per module. `null` means unlimited. */
  monthlyAnalyses: Record<Module, number | null>;
  /** Days an analysis record is retained before it is eligible for deletion. */
  retentionDays: number;
  /** Max rows returned by a single history page request. */
  historyPageSize: number;
  /** Whether the user may export a report as a file. */
  reportExport: boolean;
  /** Max characters accepted for a pasted text input. */
  maxTextChars: number;
  /** Max bytes accepted for an uploaded media file. */
  maxUploadBytes: number;
  /** Whether the account may join an organization. */
  organizations: boolean;
  /** Whether the account can act as an organization moderator. */
  moderation: boolean;
}

export interface PlanDefinition {
  id: PlanId;
  name: string;
  /** EUR. Display only - real prices come from the billing provider. */
  priceLabel: string;
  summary: string;
  limits: PlanLimits;
}

const FREE_LIMITS: PlanLimits = {
  monthlyAnalyses: { verify: 30, detect: 30, protect: 15, moderate: 0 },
  retentionDays: 30,
  historyPageSize: 25,
  reportExport: false,
  maxTextChars: 8000,
  maxUploadBytes: 2 * 1024 * 1024,
  organizations: false,
  moderation: false,
};

const PLUS_LIMITS: PlanLimits = {
  monthlyAnalyses: { verify: 500, detect: 500, protect: 200, moderate: 0 },
  retentionDays: 180,
  historyPageSize: 100,
  reportExport: true,
  maxTextChars: 20000,
  maxUploadBytes: 10 * 1024 * 1024,
  organizations: false,
  moderation: false,
};

const ORGANIZATION_LIMITS: PlanLimits = {
  monthlyAnalyses: { verify: 2000, detect: 2000, protect: 1000, moderate: 2000 },
  retentionDays: 365,
  historyPageSize: 100,
  reportExport: true,
  maxTextChars: 40000,
  maxUploadBytes: 25 * 1024 * 1024,
  organizations: true,
  moderation: true,
};

const ENTERPRISE_LIMITS: PlanLimits = {
  monthlyAnalyses: { verify: null, detect: null, protect: null, moderate: null },
  retentionDays: 730,
  historyPageSize: 250,
  reportExport: true,
  maxTextChars: 60000,
  maxUploadBytes: 50 * 1024 * 1024,
  organizations: true,
  moderation: true,
};

export const PLANS: Record<PlanId, PlanDefinition> = {
  free: {
    id: "free",
    name: "Free",
    priceLabel: "€0",
    summary: "Essential verification, threat detection and a basic privacy checklist.",
    limits: FREE_LIMITS,
  },
  plus: {
    id: "plus",
    name: "Plus",
    priceLabel: "€9 / month",
    summary: "Higher limits, longer history and report export.",
    limits: PLUS_LIMITS,
  },
  organization: {
    id: "organization",
    name: "Organization",
    priceLabel: "€49 / month",
    summary: "Shared moderation queues, roles and organization reporting.",
    limits: ORGANIZATION_LIMITS,
  },
  enterprise: {
    id: "enterprise",
    name: "Enterprise",
    priceLabel: "Contact us",
    summary: "Custom limits, configurable retention and integration options.",
    limits: ENTERPRISE_LIMITS,
  },
};

export function planFor(id: PlanId | null | undefined): PlanDefinition {
  if (!id) return PLANS.free;
  return PLANS[id] ?? PLANS.free;
}

export interface UsageSnapshot {
  /** Analyses performed per module in the current billing period. */
  used: Record<Module, number>;
}

export interface EntitlementCheck {
  allowed: boolean;
  /** The configured limit, or null when unlimited. */
  limit: number | null;
  used: number;
  remaining: number | null;
  reason?: string;
}

/**
 * Decide whether a module may run.
 *
 * A limit of 0 means "not included in this plan" rather than "exhausted", and
 * the reason distinguishes the two so the UI can offer an upgrade instead of a
 * confusing "limit reached" message.
 */
export function checkEntitlement(
  plan: PlanDefinition,
  module: Module,
  usage: UsageSnapshot,
): EntitlementCheck {
  const limit = plan.limits.monthlyAnalyses[module];

  if (plan.limits.moderation === false && module === "moderate") {
    return {
      allowed: false,
      limit: 0,
      used: usage.used[module] ?? 0,
      remaining: 0,
      reason:
        "The moderation workspace requires an Organization or Enterprise plan. You can still review flagged content yourself in Detect.",
    };
  }

  if (limit === null) {
    return { allowed: true, limit: null, used: usage.used[module] ?? 0, remaining: null };
  }

  const used = usage.used[module] ?? 0;
  if (limit === 0) {
    return {
      allowed: false,
      limit: 0,
      used,
      remaining: 0,
      reason: `The ${plan.name} plan does not include the ${module} module.`,
    };
  }
  if (used >= limit) {
    return {
      allowed: false,
      limit,
      used,
      remaining: 0,
      reason: `You have used all ${limit} ${module} analyses included in the ${plan.name} plan this period.`,
    };
  }
  return { allowed: true, limit, used, remaining: limit - used };
}

/**
 * Warn at 80% so a user is told before they are blocked rather than after.
 */
export const USAGE_WARNING_THRESHOLD = 0.8;

export function isApproachingLimit(check: EntitlementCheck): boolean {
  if (check.limit === null || check.remaining === null) return false;
  if (check.limit === 0) return false;
  return check.used / check.limit >= USAGE_WARNING_THRESHOLD;
}
