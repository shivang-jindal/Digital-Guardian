/**
 * The renderer <-> main contract.
 *
 * This file is the single definition of what the renderer is allowed to ask the
 * main process to do. The preload script implements `NalorelApi` and the
 * main process validates every payload against the schemas declared here
 * BEFORE acting on it.
 *
 * SECURITY: types alone are not validation. A compromised or buggy renderer can
 * call `window.dg.submitAnalysis` with anything, so `ipc.ts` in the main
 * process re-parses each payload with the zod schema exported here. If a channel
 * is added without a matching schema, the handler refuses it.
 */

import { z } from "zod";
import { INPUT_TYPES, MODULES, RISK_LEVELS, ANALYSIS_STATUSES } from "./enums";
import type { AnalysisStatus, InputType, Module, RiskLevel } from "./enums";
import type { ConfidenceLevel, FindingSeverity, ProviderStatus, Verdict } from "./enums";
import type { CleanedPage, SystemFilterResult, SystemFilterStatus } from "./protection";
import type { FilterSelfTest } from "./scan";
import type {
  ActionResult,
  EngineStatus,
  QuarantineItem,
  ScanResult,
  ScheduleSettings,
  ShredResult,
} from "./scan";
import type { EmailAnalysis } from "./email";
import type {
  ActivityEntryView,
  AuthenticatorEntry,
  ExposureReport,
  GeneratedPassword,
  LeakedPasswordCheckResult,
  MediaInspectResult,
  PhotoScrubResult,
  QrSafetyCheckResult,
  TotpCode,
  TotpStoreStatus,
  VaultEntry,
  VaultListResult,
  VaultReadResult,
  SpywareAuditReport,
  BrowserSecurityReport,
  SecurityProductsReport,
  FileReputationResult,
  QuietModeState,
  ApplyHardeningResult,
  QuietModeResult,
  HardeningAudit,
  FirewallStatus,
  FirewallSetResult,
  TamperProtectionStatus,
  SystemIntegrityStatus,
  LocalAuthStatus,
  PasswordSummary,
  PasswordDetail,
  OurSignatureDatabase,
  OurSecurityReport,
  OurSuppression,
  OurScanState,
  OurQuarantineEntry,
  OurFirewallRule,
  OurFirewallSyncResult,
  OurShieldStatus,
  OurBlockEntry,
  OurBlockApplyResult,
  OurConnectionMatch,
  OurEngineStats,
  OurProtectionStatus,
} from "./features";
import type {
  AntivirusOverview,
  FullScanStatus,
  ThreatHistory,
  SignatureUpdateResult,
  ProtectionEvent,
} from "./scan";
import type {
  ProtocolInfo,
  ProviderProtocolInfo,
  TunnelStatus,
  VpnParseResult,
  VpnProfileSummary,
  VpnProvider,
  WindowsConnection,
  WindowsVpnAvailability,
} from "./vpn";
import type { BackupOutcome, RestoreOutcome } from "./backup";
import type { VaultAuditEntry } from "./password";

/** Canonical channel names. Never interpolate a channel from renderer input. */
export const IPC = {
  appVersion: "app:version",
  appStatus: "app:status",
  openExternal: "app:open-external",

  analysisSubmit: "analysis:submit",
  analysisList: "analysis:list",
  analysisGet: "analysis:get",
  analysisDelete: "analysis:delete",
  analysisStats: "analysis:stats",

  reportSave: "report:save",
  reportList: "report:list",
  reportGet: "report:get",
  reportDelete: "report:delete",
  reportExportText: "report:export-text",
  reportSaveAs: "report:save-as",

  settingsGet: "settings:get",
  settingsUpdate: "settings:update",
  dataClearHistory: "data:clear-history",
  dataExportAll: "data:export-all",
  // Full-fidelity backup of the local database, and reading one back in.
  // Both go through an OS file dialog, so the renderer never names a path.
  dataBackupCreate: "data:backup-create",
  dataBackupRestore: "data:backup-restore",

  checklistGet: "checklist:get",
  checklistUpdate: "checklist:update",

  moderationListCases: "moderation:list-cases",
  moderationCreateCase: "moderation:create-case",
  moderationUpdateCase: "moderation:update-case",
  moderationGetCase: "moderation:get-case",

  providersStatus: "providers:status",
  credentialsSet: "providers:credentials-set",
  credentialsClear: "providers:credentials-clear",
  credentialsStatus: "providers:credentials-status",
  providersTest: "providers:test",

  authStatus: "auth:status",
  authConfigGet: "auth:config-get",
  authConfigSet: "auth:config-set",
  authConfigClear: "auth:config-clear",
  authBegin: "auth:begin",
  authComplete: "auth:complete",
  authSignOut: "auth:sign-out",

  // Offline unlock: no network or Google required.
  localAuthStatus: "local-auth:status",
  localAuthSetup: "local-auth:setup",
  localAuthUnlock: "local-auth:unlock",
  localAuthClear: "local-auth:clear",

  // Local password manager - session required, never a pre-auth channel.
  passwordList: "password:list",
  passwordGet: "password:get",
  passwordAdd: "password:add",
  passwordUpdate: "password:update",
  passwordDelete: "password:delete",
  passwordClearAll: "password:clear-all",
  passwordAudit: "password:audit",

  licenseStatus: "license:status",
  redeemCoupon: "license:redeem-coupon",

  // --- Sign-in log (Google Sheet webhook) ---------------------------------
  signInLogGetConfig: "signin-log:get-config",
  signInLogSetConfig: "signin-log:set-config",
  signInLogClearConfig: "signin-log:clear-config",
  signInLogTest: "signin-log:test",

  // --- Security center ------------------------------------------------------
  securitySpywareAudit: "security:spyware-audit",
  securityBrowserAudit: "security:browser-audit",
  securityProducts: "security:products",
  securityFileReputation: "security:file-reputation",

  // --- Antivirus suite ------------------------------------------------------
  avOverview: "av:overview",
  avFullScanStart: "av:full-scan-start",
  avFullScanStatus: "av:full-scan-status",
  avThreatHistory: "av:threat-history",
  avUpdateSignatures: "av:update-signatures",
  avProtectionEvents: "av:protection-events",

  // --- Security hardening --------------------------------------------------
  securityHardeningAudit: "security:hardening-audit",
  securityHardeningApply: "security:hardening-apply",

  // --- Quiet mode ("shut up") ---------------------------------------------
  quietModeGet: "quiet-mode:get",
  quietModeSet: "quiet-mode:set",

  // --- Firewall & system protection ----------------------------------------
  firewallStatus: "firewall:status",
  firewallSetProfile: "firewall:set-profile",
  tamperProtectionStatus: "tamper:status",
  systemIntegrityStatus: "integrity:status",

  // --- Digital Guardian's own AV / firewall engine --------------------------
  ourAvStatus: "our-av:status",
  ourAvPickFolder: "our-av:pick-folder",
  ourAvScanCancel: "our-av:scan-cancel",
  ourAvScanStart: "our-av:scan-start",
  ourAvScanStatus: "our-av:scan-status",
  ourAvSignatures: "our-av:signatures",
  ourAvAddSignature: "our-av:add-signature",
  ourAvVerifySignatures: "our-av:verify-signatures",
  ourAvImportSignatures: "our-av:import-signatures",
  ourAvReport: "our-av:report",
  ourAvSuppressList: "our-av:suppression-list",
  ourAvSuppressAdd: "our-av:suppression-add",
  ourAvSuppressRemove: "our-av:suppression-remove",
  ourAvQuarantineList: "our-av:quarantine-list",
  ourAvQuarantineAdd: "our-av:quarantine-add",
  ourAvQuarantineRestore: "our-av:quarantine-restore",
  ourAvQuarantineDelete: "our-av:quarantine-delete",
  ourAvFirewallRules: "our-av:firewall-rules",
  ourAvFirewallAdd: "our-av:firewall-add",
  ourAvFirewallRemove: "our-av:firewall-remove",
  ourAvFirewallToggle: "our-av:firewall-toggle",
  ourAvFirewallSync: "our-av:firewall-sync",
  ourAvFirewallRevert: "our-av:firewall-revert",

  // --- Active shield & blocklist -------------------------------------------
  ourAvShieldStart: "our-av:shield-start",
  ourAvShieldStop: "our-av:shield-stop",
  ourAvShieldStatus: "our-av:shield-status",
  ourAvBlocklist: "our-av:blocklist",
  ourAvBlockAdd: "our-av:block-add",
  ourAvBlockRemove: "our-av:block-remove",
  ourAvBlockToggle: "our-av:block-toggle",
  ourAvBlockApply: "our-av:block-apply",
  ourAvBlockRevert: "our-av:block-revert",
  ourAvConnections: "our-av:connections",

  // --- Protection service (process/network/persistence/integrity) -----------
  protectServiceStart: "protect-service:start",
  protectServiceStop: "protect-service:stop",
  protectServiceStatus: "protect-service:status",
  protectServiceCycle: "protect-service:cycle",
  protectServiceEventsClear: "protect-service:events-clear",
  protectProcessTerminate: "protect-service:process-terminate",

  // --- Protection ----------------------------------------------------------
  // Ad and tracker blocking. The main process owns the filter sets and the
  // fetch; the renderer never parses HTML or sees a filter list.
  protectSelfTest: "protect:self-test",
  protectScanPage: "protect:scan-page",
  protectInspectHtml: "protect:inspect-html",
  protectSystemStatus: "protect:system-status",
  protectSystemInstall: "protect:system-install",
  protectSystemRemove: "protect:system-remove",

  // --- Email ------------------------------------------------------------
  // Reads an .eml the user already has. Does not connect to a mailbox.
  emailAnalyse: "email:analyse",
  emailAnalyseText: "email:analyse-text",

  // --- VPN -------------------------------------------------------------
  // User-supplied configurations only. Nothing bundled, no credentials of our
  // own, and no contact with any VPN provider.
  vpnProtocols: "vpn:protocols",
  vpnValidateText: "vpn:validate-text",
  vpnValidateFile: "vpn:validate-file",
  vpnListProfiles: "vpn:list-profiles",
  vpnAddProfile: "vpn:add-profile",
  vpnRemoveProfile: "vpn:remove-profile",
  vpnTunnelStatus: "vpn:tunnel-status",

  // --- Windows native VPN ----------------------------------------------
  // Uses the VPN built into Windows rather than shipping a driver. The
  // password goes to the Windows Credential Manager once and is never kept.
  vpnWindowsAvailability: "vpn:windows-availability",
  vpnWindowsList: "vpn:windows-list",
  vpnWindowsCreate: "vpn:windows-create",
  vpnWindowsConnect: "vpn:windows-connect",
  vpnWindowsDisconnect: "vpn:windows-disconnect",
  vpnWindowsRemove: "vpn:windows-remove",

  // --- Commercial providers ------------------------------------------------
  // Presets describing how each provider's manual setup works. Contains no
  // credentials: those belong to the user's own account and are never ours.
  vpnProviders: "vpn:providers",

  // --- Scan -------------------------------------------------------------
  // Antivirus delegation, scheduling, quarantine and shredding. There is no
  // malware engine in this application; these call whatever the OS provides.
  scanEngineStatus: "scan:engine-status",
  scanPaths: "scan:paths",
  scanQuarantineList: "scan:quarantine-list",
  scanQuarantineAdd: "scan:quarantine-add",
  scanQuarantineRestore: "scan:quarantine-restore",
  scanQuarantineDelete: "scan:quarantine-delete",
  scanScheduleGet: "scan:schedule-get",
  scanScheduleSet: "scan:schedule-set",
  scanShred: "scan:shred",

  fileSelect: "file:select",
  fileReadText: "file:read-text",

  logsExport: "logs:export",

  // --- Activity ------------------------------------------------------------
  // What this install has done, read straight back out of `audit_events`. The
  // data was already being written; nothing new is collected to show it.
  activityList: "activity:list",

  // --- Media inspection ----------------------------------------------------
  // Reads a file the user picks through the OS dialog. Runs locally: no
  // provider, no upload, no third party sees the image.
  mediaInspect: "media:inspect",

  // --- Authenticator (RFC 6238) -------------------------------------------
  // Secrets live in the OS-encrypted store and are never returned after saving.
  // There is deliberately no `totp:secret` or `totp:export` channel.
  totpStatus: "totp:status",
  totpAdd: "totp:add",
  totpList: "totp:list",
  totpCode: "totp:code",
  totpRemove: "totp:remove",
  totpRename: "totp:rename",

  // --- Network exposure ----------------------------------------------------
  // What this machine is listening on. Uses the platform's own tooling; says
  // so plainly when it cannot tell.
  networkExposure: "network:exposure",

  // --- Paid features -------------------------------------------------------
  // Gated behind tierAllowsPaidFeatures(). Free tier keeps every existing
  // feature; these are optional premium capabilities.
  leakedPasswordCheck: "leaked:password-check",
  photoScrub: "photo:scrub",
  passwordGenerate: "password:generate",
  qrSafetyCheck: "qr:safety-check",
  vaultCreate: "vault:create",
  vaultRead: "vault:read",
  vaultList: "vault:list",
  vaultDelete: "vault:delete",
} as const;

export type IpcChannel = (typeof IPC)[keyof typeof IPC];

// --- Request schemas (validated in the main process) -------------------------

export const submitAnalysisSchema = z.object({
  module: z.enum(MODULES),
  inputType: z.enum(INPUT_TYPES),
  input: z.string().trim().min(1).max(60_000),
  context: z.string().trim().max(4_000).optional().nullable(),
  /**
   * Explicit opt-in for sending the input to a third-party AI provider.
   * Required whenever an AI adapter is configured: the renderer may not send
   * private text to an external service on the user's behalf without them
   * having agreed to it for this specific analysis.
   */
  allowExternalAi: z.boolean().default(false),
  /** Explicit per-submission consent to fetch a public article URL. */
  allowPageFetch: z.boolean().optional(),
  saveReport: z.boolean().default(false),
  reportTitle: z.string().trim().min(1).max(120).optional(),
  /**
   * Client-generated key so a double-click or a retry does not produce two
   * analyses and burn two provider calls.
   */
  idempotencyKey: z.string().min(8).max(100).optional(),
});
export type SubmitAnalysisRequest = z.infer<typeof submitAnalysisSchema>;

export const listAnalysesSchema = z.object({
  module: z.enum(MODULES).optional(),
  status: z.enum(ANALYSIS_STATUSES).optional(),
  risk: z.enum(RISK_LEVELS).optional(),
  q: z.string().trim().max(200).optional(),
  from: z.string().datetime().optional(),
  to: z.string().datetime().optional(),
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(25),
});
export type ListAnalysesRequest = z.infer<typeof listAnalysesSchema>;

export const idSchema = z.object({ id: z.string().uuid("Invalid identifier.") });

export const saveReportSchema = z.object({
  analysisId: z.string().uuid(),
  title: z.string().trim().min(1).max(120),
});

export const updateSettingsSchema = z.object({
  theme: z.enum(["light", "dark", "system"]).optional(),
  retentionDays: z.number().int().min(0).max(3650).optional(),
  allowExternalAiByDefault: z.boolean().optional(),
  localAiEnabled: z.boolean().optional(),
  performPageFetch: z.boolean().optional(),
  telemetryEnabled: z.boolean().optional(),
  currency: z.enum(["USD", "EUR", "GBP"]).optional(),
});

export const updateChecklistSchema = z.object({
  key: z.enum([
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
  ]),
  completed: z.boolean(),
  note: z.string().trim().max(500).optional().nullable(),
});

export const createModerationCaseSchema = z.object({
  analysisId: z.string().uuid(),
  category: z.string().trim().min(1).max(60).optional(),
  note: z.string().trim().max(2_000).optional().nullable(),
});

export const updateModerationCaseSchema = z
  .object({
    id: z.string().uuid(),
    action: z.enum(["claim", "note", "escalate", "resolve", "dismiss", "reopen"]),
    note: z.string().trim().max(2_000).optional(),
    resolutionSummary: z.string().trim().max(2_000).optional(),
  })
  .superRefine((v, ctx) => {
    if ((v.action === "resolve" || v.action === "dismiss") && !v.resolutionSummary) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["resolutionSummary"],
        message: "A written summary is required to close a case, so the decision can be reviewed.",
      });
    }
    if (v.action === "note" && !v.note) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["note"],
        message: "Write the note you want to record.",
      });
    }
  });
export type UpdateModerationCaseRequest = z.infer<typeof updateModerationCaseSchema>;

/**
 * External links.
 *
 * `z.string().url()` alone is NOT sufficient: `new URL("javascript:alert(1)")`
 * parses successfully, so the scheme has to be checked explicitly here. The
 * main process enforces the same rule again before calling `shell.openExternal`,
 * but a value that should never be accepted should not reach the second check.
 */
export const openExternalSchema = z.object({
  url: z
    .string()
    .url()
    .max(2_048)
    .refine(
      (value) => {
        try {
          return ["http:", "https:"].includes(new URL(value).protocol);
        } catch {
          return false;
        }
      },
      { message: "Only http and https links can be opened." },
    ),
});

export const setCredentialSchema = z.object({
  provider: z.enum(["ai", "search", "threatIntel", "mediaForensics", "exposure", "virusTotal"]),
  apiKey: z.string().trim().min(1).max(512),
  baseUrl: z.string().url().max(512).optional(),
  model: z.string().trim().max(120).optional(),
});

export const providerTestSchema = z.object({
  provider: z.enum(["ai", "search", "threatIntel"]),
});

// --- Activity ----------------------------------------------------------------

export const listActivitySchema = z.object({
  limit: z.coerce.number().int().min(1).max(1000).default(100),
});
export type ListActivityRequest = z.infer<typeof listActivitySchema>;

// --- Authenticator ------------------------------------------------------------

/**
 * Add an account.
 *
 * `secret` accepts either a bare base32 secret or a full `otpauth://` URI, so
 * a user can paste the QR code's text straight from an enrollment screen. When
 * a URI is supplied, its issuer, digits and period win over these fields -
 * those are the parameters the service actually enrolled, and second-guessing
 * them produces a code that does not match.
 */
export const addTotpSchema = z.object({
  label: z.string().trim().min(1, "Give the account a name you will recognise.").max(64),
  secret: z.string().trim().min(8, "That does not look like a shared secret.").max(2_048),
  issuer: z.string().trim().max(64).optional(),
  digits: z.number().int().min(6).max(8).optional(),
  periodSeconds: z.number().int().min(15).max(120).optional(),
});
export type AddTotpRequest = z.infer<typeof addTotpSchema>;

/**
 * Rename a saved account.
 *
 * Only the label and the issuer change. The secret, digits and period are not
 * part of the request, so a rename can never alter how codes are generated.
 */
export const renameTotpSchema = z.object({
  id: z.string().uuid("Invalid identifier."),
  label: z.string().trim().min(1, "Give the account a name you will recognise.").max(64),
  /** `null` or an empty string removes the issuer. Omitted keeps it. */
  issuer: z.string().trim().max(64).nullable().optional(),
});
export type RenameTotpRequest = z.infer<typeof renameTotpSchema>;

// --- Paid feature request schemas ------------------------------------------
// All are validated in the main process before any work is done.

export const leakedPasswordCheckSchema = z.object({
  password: z.string().trim().min(1, "Enter a password to check.").max(512),
});
export type LeakedPasswordCheckRequest = z.infer<typeof leakedPasswordCheckSchema>;

export const photoScrubSchema = z.object({
  // The path comes from the OS file dialog, never from renderer input.
  stripGps: z.boolean().default(true),
  stripSoftware: z.boolean().default(true),
  stripTimestamps: z.boolean().default(true),
});
export type PhotoScrubRequest = z.infer<typeof photoScrubSchema>;

export const passwordGenerateSchema = z.object({
  length: z.number().int().min(8).max(128).default(20),
  includeUpper: z.boolean().default(true),
  includeLower: z.boolean().default(true),
  includeDigits: z.boolean().default(true),
  includeSymbols: z.boolean().default(true),
  passphrase: z.boolean().default(false),
  wordCount: z.number().int().min(1).max(20).default(4),
  separator: z.string().trim().max(10).default("-"),
});
export type PasswordGenerateRequest = z.infer<typeof passwordGenerateSchema>;

export const qrSafetyCheckSchema = z.object({
  // The decoded text from the QR code, obtained client-side via jsQR.
  content: z.string().trim().min(1).max(2048),
  checkPhishing: z.boolean().default(true),
  checkMalware: z.boolean().default(true),
});
export type QrSafetyCheckRequest = z.infer<typeof qrSafetyCheckSchema>;

export const vaultCreateSchema = z.object({
  title: z.string().trim().min(1).max(200),
  type: z.enum(["note", "file"]),
  content: z.string().max(1_000_000).optional(),
  fileName: z.string().trim().max(255).optional(),
  fileSize: z.number().int().positive().max(25 * 1024 * 1024).optional(),
  /** Base64-encoded file data for file entries. */
  fileData: z.string().max(35_000_000).optional(),
});
export type VaultCreateRequest = z.infer<typeof vaultCreateSchema>;

export const vaultReadSchema = z.object({
  id: z.string().uuid("Invalid vault entry identifier."),
});
export type VaultReadRequest = z.infer<typeof vaultReadSchema>;

export const vaultListSchema = z.object({
  limit: z.coerce.number().int().min(1).max(1000).default(100),
});
export type VaultListRequest = z.infer<typeof vaultListSchema>;

export const vaultDeleteSchema = z.object({
  id: z.string().uuid("Invalid vault entry identifier."),
});
export type VaultDeleteRequest = z.infer<typeof vaultDeleteSchema>;

// --- Google sign-in (Firebase Auth) ------------------------------------------

/**
 * The Firebase *web* configuration.
 *
 * These values are NOT secrets. A Firebase web apiKey identifies the project;
 * it does not grant access, and security is enforced by Firebase Security
 * Rules plus the fact that only tokens signed by Google are accepted. Shipping
 * this object in a client is the intended, documented usage.
 *
 * What must never be shipped in a desktop binary is an Admin SDK service
 * account or its private key: an installer is extractable, so anything inside
 * it should be assumed public. See SECURITY.md.
 */
export const firebaseConfigSchema = z.object({
  apiKey: z.string().trim().min(20, "That does not look like a Firebase API key.").max(200),
  authDomain: z.string().trim().min(3).max(200),
  projectId: z.string().trim().min(3).max(100),
  appId: z.string().trim().min(5).max(200),
  /**
   * OAuth 2.0 web client ID, from Firebase console → Authentication → Sign-in
   * method → Google. Required: it cannot be derived from the project ID, and
   * guessing it produces a sign-in that fails with an opaque `redirect_uri_mismatch`.
   */
  clientId: z.string().trim().min(20).max(300),
  // Optional: needed only for push notifications, which this app does not use.
  messagingSenderId: z.string().trim().max(100).optional(),
  measurementId: z.string().trim().max(100).optional(),
});
export type FirebaseConfig = z.infer<typeof firebaseConfigSchema>;

/** Only ever the ID token issued by Google, never a refresh token or password. */
export const googleIdTokenSchema = z.object({
  idToken: z.string().min(100).max(8_000),
});

/** Redeem a coupon code to activate the paid tier (simulation). */
export const redeemCouponSchema = z.object({
  code: z.string().trim().min(1).max(64),
});
export type RedeemCouponRequest = z.infer<typeof redeemCouponSchema>;

export interface RedeemCouponResult {
  ok: boolean;
  message: string;
  status: LicenseStatus;
}

/** Security hardening - apply a single finding by ID. */
export const applyHardeningSchema = z.object({
  id: z.string().trim().min(1).max(64),
});
export type ApplyHardeningRequest = z.infer<typeof applyHardeningSchema>;

/** Enable or disable one Windows Firewall profile. */
export const setFirewallProfileSchema = z.object({
  name: z.enum(["Domain", "Public", "Private"]),
  enabled: z.boolean(),
});
export type SetFirewallProfileRequest = z.infer<typeof setFirewallProfileSchema>;

/** Digital Guardian's own engine schemas. */
export const passwordEntrySchema = z.object({
  title: z.string().trim().min(1).max(120),
  site: z.string().trim().max(300),
  username: z.string().trim().max(300),
  password: z.string().min(1).max(1000),
  notes: z.string().trim().max(2000),
});
export type PasswordEntryRequest = z.infer<typeof passwordEntrySchema>;

export const passwordUpdateSchema = passwordEntrySchema.extend({
  id: z.string().trim().min(1).max(100),
});
export type PasswordUpdateRequest = z.infer<typeof passwordUpdateSchema>;

export const localAuthSetupSchema = z.object({
  passphrase: z.string().min(10).max(200),
  hint: z.string().trim().max(80),
});
export type LocalAuthSetupRequest = z.infer<typeof localAuthSetupSchema>;

export const localAuthUnlockSchema = z.object({
  passphrase: z.string().min(1).max(200),
});
export type LocalAuthUnlockRequest = z.infer<typeof localAuthUnlockSchema>;

export const ourAvScanPathSchema = z.object({
  target: z.string().trim().min(1).max(1024),
});
export type OurAvScanPathRequest = z.infer<typeof ourAvScanPathSchema>;

export const ourAvAddSignatureSchema = z.object({
  sha256: z.string().trim().regex(/^[a-f0-9]{64}$/i),
  name: z.string().trim().min(1).max(120),
  severity: z.enum(["malicious", "suspicious"]),
  description: z.string().trim().max(1000),
  source: z.string().trim().max(120),
});
export type OurAvAddSignatureRequest = z.infer<typeof ourAvAddSignatureSchema>;

export const ourAvSuppressAddSchema = z.object({
  value: z.string().trim().min(1).max(200),
  reason: z.string().trim().min(3).max(300),
});
export type OurAvSuppressAddRequest = z.infer<typeof ourAvSuppressAddSchema>;

export const ourAvQuarantineAddSchema = z.object({
  path: z.string().trim().min(1).max(4096),
  reason: z.string().trim().max(500),
});
export type OurAvQuarantineAddRequest = z.infer<typeof ourAvQuarantineAddSchema>;

export const ourAvIdSchema = z.object({ id: z.string().trim().min(1).max(200) });
export type OurAvIdRequest = z.infer<typeof ourAvIdSchema>;

export const ourAvToggleRuleSchema = z.object({
  id: z.string().trim().min(1).max(200),
  enabled: z.boolean(),
});
export type OurAvToggleRuleRequest = z.infer<typeof ourAvToggleRuleSchema>;

export const ourAvFirewallRuleSchema = z.object({
  name: z.string().trim().min(1).max(80),
  direction: z.enum(["in", "out"]),
  action: z.enum(["allow", "block"]),
  protocol: z.enum(["tcp", "udp", "any"]),
  port: z.number().int().min(1).max(65535).nullable(),
  remoteAddress: z.string().trim().max(120).nullable(),
  program: z.string().trim().max(1024).nullable(),
  enabled: z.boolean(),
});
export type OurAvFirewallRuleRequest = z.infer<typeof ourAvFirewallRuleSchema>;

export const ourAvShieldStartSchema = z.object({
  paths: z.array(z.string().trim().min(1).max(4096)).min(1).max(20),
  autoQuarantine: z.boolean(),
});
export type OurAvShieldStartRequest = z.infer<typeof ourAvShieldStartSchema>;

export const ourAvBlockAddSchema = z.object({
  value: z.string().trim().min(1).max(253),
  type: z.enum(["domain", "ip"]),
  reason: z.string().trim().max(300),
  enabled: z.boolean(),
});
export type OurAvBlockAddRequest = z.infer<typeof ourAvBlockAddSchema>;

export const protectServiceStartSchema = z.object({
  intervalSeconds: z.number().int().min(15).max(3600),
  watchedFiles: z.array(z.string().trim().min(1).max(4096)).max(200),
});
export type ProtectServiceStartRequest = z.infer<typeof protectServiceStartSchema>;

export const protectProcessTerminateSchema = z.object({
  pid: z.number().int().min(5).max(4194304),
  /** Must be set only after the renderer has obtained explicit user consent. */
  confirmed: z.literal(true),
});
export type ProtectProcessTerminateRequest = z.infer<typeof protectProcessTerminateSchema>;

/** Quiet mode ("shut up") - suppresses non-critical alerts. */
export const setQuietModeSchema = z.object({
  enabled: z.boolean(),
});
export type SetQuietModeRequest = z.infer<typeof setQuietModeSchema>;

// --- Sign-in log (Google Sheet via Apps Script webhook) ---------------------

/** Configure where sign-in events are recorded. The URL is a bearer capability. */
export const setSignInLogConfigSchema = z.object({
  /** An HTTPS Apps Script /exec endpoint (or any HTTPS webhook). */
  url: z
    .string()
    .trim()
    .url()
    .max(2048)
    .refine((value) => new URL(value).protocol === "https:", {
      message: "The sign-in log URL must use https.",
    }),
  enabled: z.boolean().default(true),
});
export type SetSignInLogConfigRequest = z.infer<typeof setSignInLogConfigSchema>;

export interface SignInLogConfig {
  configured: boolean;
  enabled: boolean;
  /** The URL is never returned to the renderer - only enough to recognise it. */
  host: string | null;
  /** Last 8 characters, so a user can tell which endpoint is configured. */
  suffix: string | null;
}

export interface SignInLogTestResult {
  ok: boolean;
  message: string;
}

/** A file path for a hash-only reputation lookup. */
export const fileReputationSchema = z.object({
  path: z.string().trim().min(1).max(4096),
});
export type FileReputationRequest = z.infer<typeof fileReputationSchema>;

export interface AuthStatus {
  /** Firebase config has been supplied, so sign-in is possible. */
  configured: boolean;
  /** The user chose to link a Google identity to this install. */
  signedIn: boolean;
  displayName: string | null;
  email: string | null;
  photoUrl: string | null;
  /** Verified identity, straight from Google. */
  emailVerified: boolean;
  /** Unix ms at which the stored session stops working. */
  expiresAt: number | null;
  /**
   * Why sign-in is unavailable, when it is. Null while everything is fine.
   * Every reason is actionable - "not set up" is never a dead end.
   */
  unavailableReason: string | null;
  /**
   * True when this install can receive the `nalorelauth://` OAuth callback. False
   * means sign-in will start but never finish - a distinct, fixable problem
   * from "not configured".
   */
  callbackRegistered: boolean;
}

// --- Response shapes ----------------------------------------------------------

export interface AppStatus {
  version: string;
  electronVersion: string;
  chromeVersion: string;
  nodeVersion: string;
  /**
   * Node's platform name for a real build. `"browser"` is also permitted
   * because the renderer can be opened on its own during development, where
   * there is no Node at all and claiming `win32` would be a guess. Both
   * consumers only ever interpolate it into a display string.
   */
  platform: NodeJS.Platform | "browser";
  arch: string;
  databasePath: string;
  databaseHealthy: boolean;
  /** True when external providers can be reached at all. */
  online: boolean;
  theme: "light" | "dark" | "system";
  retentionDays: number;
  analysisCount: number;
  checklistCompleted: number;
  checklistTotal: number;
  openModerationCases: number;
  lastBackupAt: string | null;
}

export interface ProviderStatusInfo {
  provider: string;
  label: string;
  configured: boolean;
  /** Credential present? Never reveals the credential itself. */
  credentialPresent: boolean;
  /** Genuine last-check result, or null if never tested. */
  lastCheckedAt: string | null;
  lastCheckOk: boolean | null;
  lastCheckMessage: string | null;
  /** What turning this on would actually enable. */
  capability: string;
}

export interface Settings {
  theme: "light" | "dark" | "system";
  retentionDays: number;
  allowExternalAiByDefault: boolean;
  localAiEnabled: boolean;
  performPageFetch: boolean;
  telemetryEnabled: boolean;
  currency: "USD" | "EUR" | "GBP";
}

export interface FindingView {
  id: string | null;
  category: string;
  severity: FindingSeverity;
  isSignal: boolean;
  title: string;
  explanation: string;
  evidence: string | null;
  recommendedAction: string | null;
  confidence: ConfidenceLevel | null;
}

export interface SourceView {
  id: string;
  url: string;
  title: string | null;
  publishedAt: string | null;
  excerpt: string | null;
  stance: "supports" | "contradicts" | "context";
}

export interface ProviderOutcomeView {
  provider: string;
  status: ProviderStatus;
  detail: string;
  latencyMs: number | null;
}

export interface AnalysisSummaryView {
  id: string;
  module: Module;
  inputType: InputType;
  status: AnalysisStatus;
  riskLevel: RiskLevel | null;
  riskLabel: string | null;
  summary: string;
  /** Minimised preview of what was submitted; never the full raw input. */
  inputPreview: string;
  createdAt: string;
  completedAt: string | null;
  findingCount: number;
  sourceCount: number;
  reportId: string | null;
}

export interface AnalysisDetailView extends AnalysisSummaryView {
  input: string;
  context: string | null;
  verdict: Verdict | null;
  confidence: { level: ConfidenceLevel; caveat: string } | null;
  findings: FindingView[];
  sources: SourceView[];
  providers: ProviderOutcomeView[];
  limitations: string[];
  recommendedActions: string[];
  structured: Record<string, unknown> | null;
  expiresAt: string | null;
  /** True when at least one external provider actually contributed. */
  usedExternalData: boolean;
}

export interface ReportView {
  id: string;
  analysisId: string;
  title: string;
  module: Module;
  createdAt: string;
  expiresAt: string | null;
  status: string;
}

export interface ChecklistItemView {
  key: string;
  title: string;
  detail: string;
  category: string;
  completed: boolean;
  note: string | null;
  updatedAt: string | null;
}

export interface ModerationCaseView {
  id: string;
  analysisId: string;
  category: string | null;
  status: string;
  severity: string | null;
  preview: string;
  resolutionSummary: string | null;
  createdAt: string;
  updatedAt: string | null;
}

export interface StatsView {
  byModule: Record<string, number>;
  byRisk: Record<string, number>;
  totalAnalyses: number;
  totalReports: number;
  last30Days: number;
  providerCallsLast30Days: number;
}

export interface ListResult<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

/** Uniform error envelope. The renderer must render `message`, never a stack. */
export interface IpcError {
  code: string;
  message: string;
  details?: unknown;
}

/** The exact surface exposed on `window.dg`. */
export interface NalorelApi {
  getAppVersion(): Promise<{ version: string }>;
  getApplicationStatus(): Promise<AppStatus>;
  openExternal(url: string): Promise<{ ok: boolean }>;

  submitAnalysis(request: SubmitAnalysisRequest): Promise<{ analysis: AnalysisDetailView; deduplicated: boolean }>;
  getAnalysisHistory(request: Partial<ListAnalysesRequest>): Promise<ListResult<AnalysisSummaryView>>;
  getAnalysisReport(id: string): Promise<AnalysisDetailView>;
  deleteAnalysis(id: string): Promise<{ ok: true }>;
  getAnalysisStats(): Promise<StatsView>;

  saveReport(request: { analysisId: string; title: string }): Promise<ReportView>;
  listReports(): Promise<ReportView[]>;
  getReport(id: string): Promise<{ report: ReportView; analysis: AnalysisDetailView }>;
  deleteReport(id: string): Promise<{ ok: true }>;
  exportReportText(id: string): Promise<{ filename: string; text: string }>;
  exportReportToFile(id: string): Promise<{ ok: boolean; path?: string }>;

  getSettings(): Promise<Settings>;
  updateSettings(patch: Partial<Settings>): Promise<Settings>;
  clearHistory(): Promise<{ deleted: number }>;
  exportAllData(): Promise<{ path: string | null; count: number }>;
  /**
   * Write a full-fidelity backup of the local database through the OS save
   * dialog. Cancelling is an outcome, not an error.
   */
  createBackup(): Promise<BackupOutcome>;
  /**
   * Merge a backup back in through the OS open dialog.
   *
   * Merge, never replace: existing rows are kept, so restoring the wrong file
   * cannot destroy what is already there. Cancelling is an outcome, not an
   * error.
   */
  restoreBackup(): Promise<RestoreOutcome>;

  getChecklist(): Promise<ChecklistItemView[]>;
  updateChecklist(request: z.infer<typeof updateChecklistSchema>): Promise<ChecklistItemView[]>;

  listModerationCases(): Promise<ModerationCaseView[]>;
  createModerationCase(request: z.infer<typeof createModerationCaseSchema>): Promise<ModerationCaseView>;
  updateModerationCase(request: UpdateModerationCaseRequest): Promise<ModerationCaseView>;
  getModerationCase(id: string): Promise<ModerationCaseView & { notes: { body: string; createdAt: string }[] }>;

  getProviderStatus(): Promise<ProviderStatusInfo[]>;
  setProviderCredential(request: z.infer<typeof setCredentialSchema>): Promise<{ ok: true }>;
  clearProviderCredential(provider: string): Promise<{ ok: true }>;
  testProvider(request: z.infer<typeof providerTestSchema>): Promise<{ ok: boolean; message: string }>;

  getAuthStatus(): Promise<AuthStatus>;
  localAuthStatus(): Promise<LocalAuthStatus>;
  localAuthSetup(request: { passphrase: string; hint: string }): Promise<{ ok: boolean; message: string }>;
  localAuthUnlock(request: { passphrase: string }): Promise<{ ok: boolean; message: string }>;
  localAuthClear(): Promise<{ ok: boolean; message: string }>;
  passwordList(): Promise<{ available: boolean; entries: PasswordSummary[]; note: string }>;
  passwordGet(request: { id: string }): Promise<{ ok: boolean; message: string; entry?: PasswordDetail }>;
  passwordAdd(request: { title: string; site: string; username: string; password: string; notes: string }): Promise<{ ok: boolean; message: string }>;
  passwordUpdate(request: { id: string; title: string; site: string; username: string; password: string; notes: string }): Promise<{ ok: boolean; message: string }>;
  passwordDelete(request: { id: string }): Promise<{ ok: boolean; message: string }>;
  /** Audits saved entries in the main process; no password is returned. */
  passwordAudit(): Promise<{ available: boolean; checked: number; weak: VaultAuditEntry[]; reused: VaultAuditEntry[]; note: string }>;
  passwordClearAll(): Promise<{ ok: boolean; message: string }>;
  /**
   * Read back the stored Firebase configuration. Needed by the SDK exchange step
   * in the renderer; the values are public by design (see `FirebaseConfig`).
   */
  getAuthConfig(): Promise<FirebaseConfig>;
  setAuthConfig(config: FirebaseConfig): Promise<AuthStatus>;
  clearAuthConfig(): Promise<AuthStatus>;
  /**
   * Opens the Google sign-in page in the system browser and returns the URL to
   * send the user to. The flow returns here via the `nalorelauth://` deep link, so
   * no credential ever passes through the renderer.
   */
  beginGoogleSignIn(): Promise<{ url: string }>;
  /**
   * Exchanges a Google ID token for a verified profile, stores it encrypted,
   * and returns the resulting session.
   */
  completeGoogleSignIn(idToken: string): Promise<AuthStatus>;
  signOut(): Promise<AuthStatus>;

  selectFile(options: { accept: string[]; maxBytes: number }): Promise<{ canceled: boolean; path?: string; name?: string; size?: number }>;
  readSelectedTextFile(path: string): Promise<{ text: string; truncated: boolean }>;

  exportLogs(): Promise<{ ok: boolean; path?: string }>;

  // --- Activity ---------------------------------------------------------------
  /**
   * What this install has actually done, newest first.
   *
   * Backed by `audit_events`, which the application has been writing all along
   * and never surfaced. Reading it collects nothing new.
   */
  listActivity(request?: { limit?: number }): Promise<ActivityEntryView[]>;

  // --- Media inspection -------------------------------------------------------
  /**
   * Inspect an image or document the user chooses through the OS dialog.
   *
   * Runs entirely locally. The renderer never names a path, so this cannot be
   * pointed at a file the user did not select.
   */
  inspectMedia(): Promise<MediaInspectResult>;

  // --- Authenticator ----------------------------------------------------------
  /** Whether the OS-encrypted store is usable, and how many accounts it holds. */
  totpStatus(): Promise<TotpStoreStatus>;
  /**
   * Save an account. The secret is encrypted and written by the main process
   * and is never returned again - only the resulting code comes back.
   */
  addTotpAccount(request: AddTotpRequest): Promise<TotpCode>;
  /** Accounts without their secrets. There is no channel that returns one. */
  listTotpAccounts(): Promise<AuthenticatorEntry[]>;
  /** The code that is valid right now, plus how long it stays valid. */
  getCurrentTotpCode(id: string): Promise<TotpCode>;
  removeTotpAccount(id: string): Promise<{ ok: true }>;
  /** Correct an account's label or issuer. The secret is untouched. */
  renameTotpAccount(request: RenameTotpRequest): Promise<AuthenticatorEntry>;

  // --- Network exposure -------------------------------------------------------
  /** What this machine is listening on, and what that means. */
  checkNetworkExposure(): Promise<ExposureReport>;

  // --- Paid features ----------------------------------------------------------
  // Gated behind tierAllowsPaidFeatures() in the main process. The renderer
  // may call them freely; the main process refuses when paid features are off.
  checkLeakedPassword(request: LeakedPasswordCheckRequest): Promise<LeakedPasswordCheckResult>;
  scrubPhoto(request: Partial<PhotoScrubRequest>): Promise<PhotoScrubResult>;
  generatePassword(request: Partial<PasswordGenerateRequest>): Promise<GeneratedPassword>;
  checkQrSafety(request: Partial<QrSafetyCheckRequest>): Promise<QrSafetyCheckResult>;
  createVaultEntry(request: Partial<VaultCreateRequest>): Promise<VaultEntry>;
  listVaultEntries(request?: Partial<VaultListRequest>): Promise<VaultListResult>;
  readVaultEntry(request: VaultReadRequest): Promise<VaultReadResult>;
  deleteVaultEntry(request: VaultDeleteRequest): Promise<{ ok: true }>;

  getLicenseStatus(): Promise<LicenseStatus>;
  redeemCoupon(request: RedeemCouponRequest): Promise<RedeemCouponResult>;

  // --- Sign-in log ----------------------------------------------------------
  getSignInLogConfig(): Promise<SignInLogConfig>;
  setSignInLogConfig(request: SetSignInLogConfigRequest): Promise<SignInLogConfig>;
  clearSignInLogConfig(): Promise<SignInLogConfig>;
  testSignInLog(): Promise<SignInLogTestResult>;

  // --- Security center ------------------------------------------------------
  spywareAudit(): Promise<SpywareAuditReport>;
  browserAudit(): Promise<BrowserSecurityReport>;
  securityProducts(): Promise<SecurityProductsReport>;
  fileReputation(path: string): Promise<FileReputationResult>;

  // --- Antivirus suite ------------------------------------------------------
  avOverview(): Promise<AntivirusOverview>;
  avFullScanStart(): Promise<{ started: boolean; message: string; engine: string }>;
  avFullScanStatus(): Promise<FullScanStatus>;
  avThreatHistory(): Promise<ThreatHistory>;
  avUpdateSignatures(): Promise<SignatureUpdateResult>;
  avProtectionEvents(): Promise<ProtectionEvent[]>;

  // --- Security hardening ---------------------------------------------------
  spywareAudit(): Promise<SpywareAuditReport>;
  hardeningAudit(): Promise<HardeningAudit>;
  applyHardening(request: ApplyHardeningRequest): Promise<ApplyHardeningResult>;

  // --- Quiet mode ("shut up") ----------------------------------------------
  quietModeGet(): Promise<QuietModeState>;
  quietModeSet(request: SetQuietModeRequest): Promise<QuietModeResult>;

  // --- Firewall & system protection ----------------------------------------
  firewallStatus(): Promise<FirewallStatus>;
  firewallSetProfile(request: SetFirewallProfileRequest): Promise<FirewallSetResult>;
  tamperProtectionStatus(): Promise<TamperProtectionStatus>;
  systemIntegrityStatus(): Promise<SystemIntegrityStatus>;

  // --- Digital Guardian's own AV / firewall engine --------------------------
  ourAvStatus(): Promise<OurScanState & { engineStats: OurEngineStats }>;
  ourAvPickFolder(): Promise<{ canceled: boolean; path: string | null }>;
  ourAvScanCancel(): Promise<{ ok: boolean; message: string }>;
  ourAvScanStart(request: OurAvScanPathRequest): Promise<{ started: boolean; message: string }>;
  ourAvScanStatus(): Promise<OurScanState>;
  ourAvSignatures(): Promise<OurSignatureDatabase>;
  ourAvAddSignature(request: OurAvAddSignatureRequest): Promise<{ ok: boolean; message: string }>;
  ourAvVerifySignatures(): Promise<{ ok: boolean; errors: string[]; count: number; digest: string }>;
  ourAvImportSignatures(): Promise<{ ok: boolean; message: string; count?: number; digest?: string }>;
  ourAvReport(): Promise<OurSecurityReport>;
  ourAvSuppressList(): Promise<OurSuppression[]>;
  ourAvSuppressAdd(request: OurAvSuppressAddRequest): Promise<{ ok: boolean; message: string }>;
  ourAvSuppressRemove(request: OurAvIdRequest): Promise<{ ok: boolean; message: string }>;
  ourAvQuarantineList(): Promise<OurQuarantineEntry[]>;
  ourAvQuarantineAdd(request: OurAvQuarantineAddRequest): Promise<{ ok: boolean; message: string }>;
  ourAvQuarantineRestore(request: OurAvIdRequest): Promise<{ ok: boolean; message: string }>;
  ourAvQuarantineDelete(request: OurAvIdRequest): Promise<{ ok: boolean; message: string }>;
  ourAvFirewallRules(): Promise<OurFirewallRule[]>;
  ourAvFirewallAdd(request: OurAvFirewallRuleRequest): Promise<{ ok: boolean; message: string }>;
  ourAvFirewallRemove(request: OurAvIdRequest): Promise<{ ok: boolean; message: string }>;
  ourAvFirewallToggle(request: OurAvToggleRuleRequest): Promise<{ ok: boolean; message: string }>;
  ourAvFirewallSync(): Promise<OurFirewallSyncResult>;
  ourAvFirewallRevert(): Promise<{ ok: boolean; message: string }>;

  // --- Active shield & blocklist --------------------------------------------
  ourAvShieldStart(request: OurAvShieldStartRequest): Promise<{ started: boolean; message: string }>;
  ourAvShieldStop(): Promise<{ ok: boolean; message: string }>;
  ourAvShieldStatus(): Promise<OurShieldStatus>;
  ourAvBlocklist(): Promise<OurBlockEntry[]>;
  ourAvBlockAdd(request: OurAvBlockAddRequest): Promise<{ ok: boolean; message: string }>;
  ourAvBlockRemove(request: OurAvIdRequest): Promise<{ ok: boolean; message: string }>;
  ourAvBlockToggle(request: OurAvToggleRuleRequest): Promise<{ ok: boolean; message: string }>;
  ourAvBlockApply(): Promise<OurBlockApplyResult>;
  ourAvBlockRevert(): Promise<{ ok: boolean; message: string }>;
  ourAvConnections(): Promise<{
    available: boolean;
    checked: number;
    matches: OurConnectionMatch[];
    note: string;
  }>;

  // --- Protection service ---------------------------------------------------
  protectServiceStart(request: ProtectServiceStartRequest): Promise<{ started: boolean; message: string }>;
  protectServiceStop(): Promise<{ ok: boolean; message: string }>;
  protectServiceStatus(): Promise<OurProtectionStatus>;
  protectServiceCycle(): Promise<{ ok: boolean; message: string }>;
  protectServiceEventsClear(): Promise<{ ok: boolean; message: string }>;
  protectProcessTerminate(request: ProtectProcessTerminateRequest): Promise<{ ok: boolean; message: string }>;

  // --- Protection -----------------------------------------------------------
  /** Fetch a page over the SSRF-guarded fetcher, analyse and strip it. */
  protectScanPage(url: string): Promise<CleanedPage>;
  /** Analyse HTML the user already has, without fetching anything. */
  protectInspectHtml(html: string, pageUrl: string): Promise<CleanedPage>;
  protectSystemStatus(): Promise<SystemFilterStatus>;
  protectSystemInstall(): Promise<SystemFilterResult>;
  protectSystemRemove(): Promise<SystemFilterResult>;
  /**
   * Verifies the system filter is actually taking effect.
   *
   * Reports what is happening now, not what was configured, because DNS-over-HTTPS
   * defeats a hosts file silently and must not look like success.
   */
  protectSelfTest(): Promise<FilterSelfTest>;

  // --- Scan -------------------------------------------------------------------
  /** Which antivirus engine this machine has, if any. */
  scanEngineStatus(): Promise<EngineStatus>;
  scanPaths(paths: string[]): Promise<ScanResult>;
  scanQuarantineList(): Promise<QuarantineItem[]>;
  scanQuarantineAdd(path: string): Promise<ActionResult>;
  /**
   * Restore a quarantined file. The destination is chosen in a save dialog
   * owned by the main process - the renderer never names a path, because the
   * file being written is one that was quarantined as dangerous.
   */
  scanQuarantineRestore(name: string): Promise<ActionResult>;
  scanQuarantineDelete(name: string): Promise<ActionResult>;
  scanScheduleGet(): Promise<ScheduleSettings>;
  scanScheduleSet(
    settings: Partial<Pick<ScheduleSettings, "enabled" | "intervalHours" | "targetPath" | "mode">>,
  ): Promise<ScheduleSettings>;
  scanShred(path: string): Promise<ShredResult>;

  // --- Email ---------------------------------------------------------------
  /**
   * Analyse an .eml file the user selected.
   *
   * There is no mailbox access anywhere in this application. The user supplies
   * a file, and nothing is fetched.
   */
  emailAnalyse(): Promise<EmailAnalysis>;
  /** Analyse pasted email source directly, for users who cannot produce a file. */
  emailAnalyseText(source: string): Promise<EmailAnalysis>;

  // --- VPN -------------------------------------------------------------------
  /** Metadata for the protocols presented, including which are refused. */
  vpnProtocols(): Promise<ProtocolInfo[]>;
  /** Validate pasted configuration text. */
  vpnValidateText(source: string): Promise<VpnParseResult>;
  /** Validate a configuration file the user chose through the OS dialog. */
  vpnValidateFile(): Promise<VpnParseResult>;
  vpnListProfiles(): Promise<VpnProfileSummary[]>;
  vpnAddProfile(label: string, source: string): Promise<{ ok: boolean; message: string }>;
  vpnRemoveProfile(id: string): Promise<{ ok: boolean; message: string }>;
  /** What the machine's network state actually shows. */
  vpnTunnelStatus(): Promise<TunnelStatus>;

  // --- Windows native VPN ---------------------------------------------------
  /** Whether this copy of Windows exposes its built-in VPN. */
  vpnWindowsAvailability(): Promise<WindowsVpnAvailability>;
  /** Every VPN profile Windows knows about, with its real connection state. */
  vpnWindowsList(): Promise<WindowsConnection[]>;
  /**
   * Create a Windows VPN profile.
   *
   * The password is handed to Windows' Credential Manager and is not retained
   * by Digital Guardian.
   */
  vpnWindowsCreate(input: {
    name: string;
    serverAddress: string;
    tunnelType: string;
    username: string;
    password: string;
    splitTunnel: boolean;
  }): Promise<{ ok: boolean; message: string }>;
  vpnWindowsConnect(name: string): Promise<{ ok: boolean; message: string }>;
  vpnWindowsDisconnect(name: string): Promise<{ ok: boolean; message: string }>;
  vpnWindowsRemove(name: string): Promise<{ ok: boolean; message: string }>;

  // --- Commercial providers --------------------------------------------------
  /**
   * Provider presets and protocol details.
   *
   * No credentials are included, because no provider publishes any: they are
   * per-account and rotate.
   */
  vpnProviders(): Promise<{ providers: VpnProvider[]; protocols: ProviderProtocolInfo[] }>;
}

// --- Licensing ---------------------------------------------------------------
//
// Billing has been removed and Digital Guardian is free. These types survive only so the
// interface around them does not have to be rebuilt if paid access is ever
// reintroduced. `active` is currently always true and has no code path that
// can return false - see electron/src/main/security/license.ts.

export type LicensePlan = "standard" | "supporter";

/**
 * What this install is entitled to do.
 *
 * `tier` is the only field the application ever enforced. Everything else is
 * information for the interface.
 */
export type LicenseTier = "trial" | "standard" | "supporter" | "expired" | "none";

export interface LicenseStatus {
  tier: LicenseTier;
  plan: LicensePlan | null;
  /** Unix ms. Null while nothing expires. */
  expiresAt: number | null;
  /** True while the features are reachable. Currently always true. */
  active: boolean;
  /**
   * Days of usable operation left, or null when there is no countdown. Null is
   * the honest answer now: there is no trial and nothing to count down to.
   */
  daysRemaining: number | null;
  /** Set when the state is anything other than "everything is fine". */
  reason: string | null;
  /** Whether a billing provider has been configured at all. */
  billingConfigured: boolean;
  /** Whether a paid entitlement could be verified from this machine at all. */
  verificationReachable: boolean;
  /**
   * How the current tier was activated: free, a coupon code, the dev env flag,
   * or a future real payment. Payment is not wired up yet; the coupon path is
   * a simulation that behaves exactly like a paid activation.
   */
  source: "free" | "coupon" | "env" | "payment";
  /** The redeemed coupon code, when source is "coupon". */
  couponCode: string | null;
  /** True when access was activated by a simulation (coupon) rather than payment. */
  simulation: boolean;
}
