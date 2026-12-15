/**
 * Canonical enumerations for Digital Guardian.
 *
 * These are the single source of truth for the values that appear in the
 * database, in API payloads and in the UI. The database mirrors the important
 * ones as real Postgres enums so that an invalid value can never be written
 * even by a buggy or malicious client.
 */

/** The four product modules. Stored in `analyses.module`. */
export const MODULES = ["verify", "detect", "protect", "moderate"] as const;
export type Module = (typeof MODULES)[number];

/** Lifecycle of an analysis record. Stored in `analyses.status`. */
export const ANALYSIS_STATUSES = [
  "pending",
  "processing",
  "completed",
  "failed",
  "cancelled",
] as const;
export type AnalysisStatus = (typeof ANALYSIS_STATUSES)[number];

/** What kind of thing was submitted. Stored in `analyses.input_type`. */
export const INPUT_TYPES = [
  // verify
  "claim_text",
  "claim_url",
  // detect
  "url",
  "message_text",
  "message_image",
  "media",
  // protect
  "privacy_policy_text",
  "privacy_policy_url",
  "website",
  // moderate
  "moderation_text",
] as const;
export type InputType = (typeof INPUT_TYPES)[number];

/**
 * User-facing risk vocabulary.
 *
 * Deliberately no percentages: the underlying heuristics are not calibrated
 * probabilities, so presenting a number would be misleading. `inconclusive` is
 * a first-class outcome and must never be collapsed into `low`.
 */
export const RISK_LEVELS = ["informational", "low", "caution", "high", "inconclusive"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

/** Ordered low -> high, used for sorting and for threshold comparisons. */
export const RISK_ORDER: Record<RiskLevel, number> = {
  informational: 0,
  low: 1,
  inconclusive: 2,
  caution: 3,
  high: 4,
};

/** Severity attached to an individual finding. */
export const FINDING_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

export const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * How confident the engine is that its own findings are correct.
 *
 * This is a qualitative self-assessment of evidence coverage, NOT a
 * probability that the verdict is true. The UI labels it accordingly.
 */
export const CONFIDENCE_LEVELS = ["weak", "moderate", "strong"] as const;
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];

/**
 * Result of every outbound provider call.
 *
 * The distinction between `not_configured` and `unavailable` matters: the
 * first is an operator action, the second is an outage. Neither may ever be
 * reported to the user as a successful analysis.
 */
export const PROVIDER_STATUSES = ["ok", "not_configured", "unavailable", "error", "skipped"] as const;
export type ProviderStatus = (typeof PROVIDER_STATUSES)[number];

export const PLAN_IDS = ["free", "plus", "organization", "enterprise"] as const;
export type PlanId = (typeof PLAN_IDS)[number];

export const SUBSCRIPTION_STATUSES = [
  "active",
  "trialing",
  "past_due",
  "canceled",
  "incomplete",
] as const;
export type SubscriptionStatus = (typeof SUBSCRIPTION_STATUSES)[number];

/**
 * Roles are ordered from least to most privileged so that a simple numeric
 * comparison answers "at least moderator" questions. Role checks are always
 * performed server-side against the database, never from the client.
 */
export const ORG_ROLES = ["member", "moderator", "admin"] as const;
export type OrgRole = (typeof ORG_ROLES)[number];

export const ORG_ROLE_ORDER: Record<OrgRole, number> = {
  member: 0,
  moderator: 1,
  admin: 2,
};

export const MEMBERSHIP_STATUSES = ["active", "suspended"] as const;
export type MembershipStatus = (typeof MEMBERSHIP_STATUSES)[number];

/** Verification verdicts. They describe the evidence, not reality. */
export const VERDICTS = [
  "supported",
  "contradicted",
  "mixed",
  "insufficient_evidence",
  "opinion",
] as const;
export type Verdict = (typeof VERDICTS)[number];

/**
 * Moderation categories. Each is an *indicator* that warrants human review,
 * never a finding of guilt.
 */
export const MODERATION_CATEGORIES = [
  "harassment",
  "insult",
  "threat",
  "hate",
  "sexual_harassment",
  "spam",
  "manipulation",
  "repeated_contact",
  "self_harm_reference",
] as const;
export type ModerationCategory = (typeof MODERATION_CATEGORIES)[number];

export const CASE_STATUSES = [
  "pending",
  "assigned",
  "in_review",
  "escalated",
  "resolved",
  "dismissed",
] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];

export const NOTIFICATION_CATEGORIES = [
  "analysis_completed",
  "analysis_failed",
  "report_expiring",
  "case_assigned",
  "case_updated",
  "usage_limit",
  "security",
] as const;
export type NotificationCategory = (typeof NOTIFICATION_CATEGORIES)[number];

export const AUDIT_ACTIONS = [
  "auth.register",
  "auth.login",
  "auth.login_failed",
  "auth.logout",
  "auth.password_changed",
  "auth.account_deleted",
  "profile.updated",
  "analysis.created",
  "analysis.deleted",
  "report.created",
  "report.deleted",
  "org.created",
  "org.member_added",
  "org.member_role_changed",
  "org.member_removed",
  "case.created",
  "case.assigned",
  "case.escalated",
  "case.resolved",
  "case.dismissed",
  "case.reopened",
  "case.note_added",
  "billing.updated",
  "admin.role_granted",
] as const;
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

/** Which providers a given module may attempt to use. */
export const MODULE_PROVIDERS: Record<Module, readonly string[]> = {
  verify: ["search", "ai"],
  detect: ["threat_intel", "ai", "media_forensics"],
  protect: ["ai"],
  moderate: ["ai"],
};

export function isModule(value: unknown): value is Module {
  return typeof value === "string" && (MODULES as readonly string[]).includes(value);
}

export function isRiskLevel(value: unknown): value is RiskLevel {
  return typeof value === "string" && (RISK_LEVELS as readonly string[]).includes(value);
}
