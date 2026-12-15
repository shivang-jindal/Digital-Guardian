/**
 * Request schemas shared by the API and the forms that produce them.
 *
 * Two layers of size limiting exist on purpose:
 *   - these absolute maxima reject obviously abusive payloads before any work;
 *   - `plan.limits.maxTextChars` applies the per-plan entitlement afterwards.
 */

import { z } from "zod";
import { CASE_STATUSES, INPUT_TYPES, MODERATION_CATEGORIES, MODULES, ORG_ROLES } from "./enums";

/** Hard ceiling regardless of plan. */
export const ABSOLUTE_MAX_TEXT = 60_000;
export const ABSOLUTE_MAX_CONTEXT = 4_000;

/** --- Auth -------------------------------------------------------------- */

const email = z
  .string()
  .trim()
  .min(3)
  .max(254)
  .email("Enter a valid email address.")
  .transform((v) => v.toLowerCase());

/**
 * Only a length floor is enforced. Composition rules push legitimate users
 * towards predictable passwords; instead the account is checked against a
 * breach list and users are nudged towards a password manager.
 */
export const password = z.string().min(12, "Use at least 12 characters.").max(200);

export const registerSchema = z.object({
  email,
  password,
  displayName: z.string().trim().min(2).max(60).optional(),
  acceptedTerms: z.literal(true, {
    errorMap: () => ({ message: "You must accept the terms to create an account." }),
  }),
});
export type RegisterInput = z.infer<typeof registerSchema>;

export const loginSchema = z.object({
  email,
  password: z.string().min(1).max(200),
});
export type LoginInput = z.infer<typeof loginSchema>;

export const forgotPasswordSchema = z.object({ email });

export const resetPasswordSchema = z.object({
  token: z.string().min(10).max(200),
  password,
});

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(200),
  newPassword: password,
});

/** --- Profile & preferences --------------------------------------------- */

/** Per-category email/in-app toggles. Unknown keys are rejected by zod. */
export const notificationPreferencesSchema = z.object({
  analysis_completed: z.boolean().optional(),
  analysis_failed: z.boolean().optional(),
  report_expiring: z.boolean().optional(),
  case_assigned: z.boolean().optional(),
  case_updated: z.boolean().optional(),
  usage_limit: z.boolean().optional(),
  security: z.boolean().optional(),
});
export type NotificationPreferences = z.infer<typeof notificationPreferencesSchema>;

export const updateProfileSchema = z.object({
  displayName: z.string().trim().min(2).max(60).nullable(),
  locale: z.enum(["en", "de", "fr", "es"]).nullable(),
});
export type UpdateProfileInput = z.infer<typeof updateProfileSchema>;

export const updatePreferencesSchema = z.object({
  theme: z.enum(["light", "dark", "system"]).nullable(),
  retentionDaysOverride: z.number().int().min(7).max(730).nullable(),
  analyticsEnabled: z.boolean().nullable(),
  // A partial object rather than a record, so an unknown category key is
  // rejected instead of silently ignored.
  notificationPreferences: notificationPreferencesSchema.nullable(),
});
export type UpdatePreferencesInput = z.infer<typeof updatePreferencesSchema>;

/** --- Analyses ----------------------------------------------------------- */

export const createAnalysisSchema = z
  .object({
    module: z.enum(MODULES),
    inputType: z.enum(INPUT_TYPES),
    input: z.string().trim().min(1).max(ABSOLUTE_MAX_TEXT),
    context: z.string().trim().max(ABSOLUTE_MAX_CONTEXT).optional().nullable(),
    /**
     * Client-generated idempotency key. Re-submitting the same key returns the
     * original analysis instead of creating a duplicate, which prevents a
     * double-tap from burning two provider calls.
     */
    idempotencyKey: z.string().min(8).max(100).optional(),
    /** Persist the result as a saved report. */
    saveReport: z.boolean().optional(),
    reportTitle: z.string().trim().min(1).max(120).optional(),
  })
  .refine(
    (v) => !(v.inputType === "media" || v.inputType === "message_image") || /^upload:/.test(v.input),
    { message: "Upload the file before starting the analysis.", path: ["input"] },
  );
export type CreateAnalysisInput = z.infer<typeof createAnalysisSchema>;

export const listAnalysesSchema = z.object({
  module: z.enum(MODULES).optional(),
  status: z.enum(["pending", "processing", "completed", "failed", "cancelled"]).optional(),
  inputType: z.enum(INPUT_TYPES).optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  risk: z.enum(["informational", "low", "caution", "high", "inconclusive"]).optional(),
  q: z.string().trim().max(200).optional(),
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(250).default(25),
});
export type ListAnalysesInput = z.infer<typeof listAnalysesSchema>;

/** --- Reports ------------------------------------------------------------ */

export const createReportSchema = z.object({
  analysisId: z.string().uuid(),
  title: z.string().trim().min(1).max(120),
});

export const listReportsSchema = z.object({
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});

/** --- Moderation --------------------------------------------------------- */

export const createCaseSchema = z.object({
  content: z.string().trim().min(1).max(ABSOLUTE_MAX_TEXT),
  organizationId: z.string().uuid().optional(),
  category: z.enum(MODERATION_CATEGORIES).optional(),
  severityHint: z.enum(["low", "medium", "high"]).optional(),
  /** Optional pointer to the analysis that produced the flag. */
  analysisId: z.string().uuid().optional(),
});
export type CreateCaseInput = z.infer<typeof createCaseSchema>;

export const listCasesSchema = z.object({
  organizationId: z.string().uuid().optional(),
  status: z.enum(CASE_STATUSES).optional(),
  category: z.enum(MODERATION_CATEGORIES).optional(),
  assignedToMe: z.coerce.boolean().optional(),
  severity: z.enum(["low", "medium", "high", "critical"]).optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});
export type ListCasesInput = z.infer<typeof listCasesSchema>;

export const caseNoteSchema = z.object({
  body: z.string().trim().min(1).max(4000),
});

export const updateCaseSchema = z
  .object({
    action: z.enum(["assign", "claim", "escalate", "resolve", "dismiss", "reopen", "request_context"]),
    note: z.string().trim().max(4000).optional(),
    assigneeId: z.string().uuid().optional(),
    resolutionSummary: z.string().trim().max(4000).optional(),
    reason: z.string().trim().max(500).optional(),
  })
  .superRefine((v, ctx) => {
    if ((v.action === "resolve" || v.action === "dismiss") && !v.resolutionSummary) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["resolutionSummary"],
        message: "A written summary is required to close a case, so the decision can be reviewed.",
      });
    }
    if (v.action === "assign" && !v.assigneeId) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["assigneeId"],
        message: "Choose the moderator to assign this case to.",
      });
    }
    if (v.action === "request_context" && !v.note) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["note"],
        message: "Explain what additional context is needed.",
      });
    }
  });
export type UpdateCaseInput = z.infer<typeof updateCaseSchema>;

/** --- Organizations ------------------------------------------------------ */

export const createOrgSchema = z.object({
  name: z.string().trim().min(2).max(80),
  kind: z.enum(["school", "community", "business", "nonprofit", "other"]),
});

export const addMemberSchema = z.object({
  email,
  role: z.enum(ORG_ROLES),
});

export const changeMemberRoleSchema = z.object({
  role: z.enum(ORG_ROLES) });

export const idParamSchema = z.object({ id: z.string().uuid("Invalid identifier.") });

/** --- Notifications ------------------------------------------------------ */

export const markNotificationsSchema = z.object({
  ids: z.array(z.string().uuid()).min(1).max(200),
  read: z.boolean(),
});

/** --- Protect: checklist ------------------------------------------------- */

export const checklistKeySchema = z.enum([
  "unique_passwords",
  "password_manager",
  "mfa",
  "recovery_options",
  "software_updates",
  "device_lock",
  "suspicious_login_awareness",
  "phishing_awareness",
  "privacy_settings",
  "recovery_planning",
]);
export type ChecklistKey = z.infer<typeof checklistKeySchema>;

export const updateChecklistSchema = z.object({
  key: checklistKeySchema,
  completed: z.boolean(),
  /** Optional user note. Never store an actual password or recovery code. */
  note: z.string().trim().max(500).optional().nullable(),
});

/** --- Billing ------------------------------------------------------------ */

export const checkoutSchema = z.object({
  planId: z.enum(["plus", "organization"]),
  /** Idempotency key forwarded to the billing provider. */
  idempotencyKey: z.string().min(8).max(100),
});

export type CheckoutInput = z.infer<typeof checkoutSchema>;
