/**
 * Response shapes for the five locally-computed tools added in October 2026:
 * the activity log, media inspection, the authenticator and the network
 * exposure check.
 *
 * The password auditor deliberately has no entry point here - it is a pure
 * function in `password.ts` called by the renderer, because its input is the
 * one value in this application that must never be serialised across a process
 * boundary.
 */

import type { FindingSeverity } from "./enums";

// --- Activity log -------------------------------------------------------------

/**
 * One entry from `audit_events`.
 *
 * Deliberately thin. The audit table records that an operation happened and
 * what it acted on - an identifier and an outcome - never the content of what
 * was analysed, because that table sits in an unencrypted SQLite file that
 * users open when they ask for help.
 */
export interface ActivityEntryView {
  id: string;
  /** Stable event key, e.g. `analysis.created`. */
  event: string;
  entityType: string | null;
  entityId: string | null;
  createdAt: string;
}

/**
 * A human grouping for the raw event keys.
 *
 * Lives in the renderer so that a new event type added in the main process
 * still appears in the log - under "Other" - rather than disappearing because
 * nobody remembered a `switch` somewhere.
 */
export const ACTIVITY_GROUPS = [
  "analysis",
  "report",
  "case",
  "settings",
  "credential",
  "session",
  "data",
  "media",
  "authenticator",
  "other",
] as const;

export type ActivityGroup = (typeof ACTIVITY_GROUPS)[number];

export function activityGroupFor(event: string): ActivityGroup {
  const head = event.split(".")[0] ?? "";
  switch (head) {
    case "analysis":
      return "analysis";
    case "report":
      return "report";
    case "case":
      return "case";
    case "settings":
      return "settings";
    case "credential":
      return "credential";
    case "auth":
      return "session";
    case "data":
      return "data";
    case "media":
      return "media";
    case "totp":
      return "authenticator";
    default:
      return "other";
  }
}

// --- Media inspection ---------------------------------------------------------

export interface MediaFinding {
  id: string;
  category: string;
  severity: FindingSeverity;
  title: string;
  explanation: string;
  /** Concrete evidence: a byte offset, a tag name, a mismatched extension. */
  evidence: string | null;
  recommendedAction: string | null;
}

export type MediaMetadataGroup =
  | "capture"
  | "device"
  | "software"
  | "location"
  | "image"
  | "document"
  | "other";

export interface MediaMetadataEntry {
  /** Machine key, e.g. `exif.datetime_original`. Stable for sorting. */
  key: string;
  label: string;
  value: string;
  group: MediaMetadataGroup;
  /**
   * True for values that identify a person or a place. The UI marks these so
   * "this photo knows where you were" is visible without reading every row.
   */
  private?: boolean;
}

export interface MediaInspection {
  filename: string;
  sizeBytes: number;
  /** What the filename claims, e.g. `.jpg`. */
  extension: string;
  /** What the bytes actually are. */
  actualKind: string;
  actualExtension: string;
  /** Extension and bytes disagree - the classic way a file is disguised. */
  typeMismatch: boolean;
  /** The bytes are a program, whatever the filename says. */
  executable: boolean;
  /** Null when the format carries no such field at all, so "no" is not assumed. */
  geotagged: boolean | null;
  metadata: MediaMetadataEntry[];
  findings: MediaFinding[];
  /** What this check does not and cannot establish. Always non-empty. */
  limitations: string[];
  inspectedAt: string;
}

/** Cancellation is not an error and must not render as one. */
export type MediaInspectResult = { canceled: true } | { canceled: false; inspection: MediaInspection };

// --- Authenticator (RFC 6238) -------------------------------------------------

/**
 * A stored account, without its secret.
 *
 * The secret never leaves the main process after it is saved. There is no
 * channel that returns it, no export, and no "reveal" - the only value this
 * interface exposes is a freshly generated code.
 */
export interface AuthenticatorEntry {
  id: string;
  label: string;
  /** From the `otpauth://` issuer, when the account was added by URI. */
  issuer: string | null;
  createdAt: string;
}

export interface TotpCode {
  id: string;
  /** The current code, spaced for reading: `123 456`. */
  code: string;
  digits: number;
  periodSeconds: number;
  /** Whole seconds until the code rolls over. */
  secondsRemaining: number;
}

export interface TotpStoreStatus {
  /**
   * False when the OS provides no encrypted store. In that case nothing can be
   * saved, and the screen says so rather than pretending to work.
   */
  available: boolean;
  reason: string | null;
  count: number;
}

// --- Network exposure ---------------------------------------------------------

export type ListenerScope = "loopback" | "any" | "interface";
export type ListenerAttention = "none" | "review" | "attention";

export interface Listener {
  protocol: "tcp" | "udp";
  /** As the OS reported it: `0.0.0.0`, `::`, `127.0.0.1`, or an interface address. */
  address: string;
  port: number;
  scope: ListenerScope;
  processId: number | null;
  processName: string | null;
  /** Well-known service for the port, when there is one. */
  service: string | null;
  attention: ListenerAttention;
  /** Why this row is flagged. Null when it is not. */
  note: string | null;
}

export interface ExposureReport {
  platform: string;
  /** False when the platform check could not be run or parsed. */
  available: boolean;
  reason: string | null;
  checkedAt: string;
  listeners: Listener[];
  counts: {
    total: number;
    /** Bound to every interface - reachable from the network, not just this machine. */
    external: number;
    loopback: number;
    unknownProcess: number;
  };
  /** One sentence that follows from the counts, not a restatement of them. */
  summary: string;
  limitations: string[];
}

// --- Paid feature: leaked password check -----------------------------------

export interface LeakedPasswordCheckResult {
  /** The first 5 hex chars of the SHA-1 hash that was sent to HIBP. */
  prefix: string;
  /** Whether any breach was found for this password. */
  found: boolean;
  /** Number of breaches the password appears in (0 when not found). */
  count: number;
  /** Example breach names when found, truncated for display. */
  breaches: string[];
  checkedAt: string;
  /** What this check does not establish. Always non-empty. */
  limitations: string[];
}

// --- Paid feature: photo metadata scrubber ---------------------------------

export type PhotoScrubResult =
  | { canceled: true }
  | {
      canceled: false;
      originalPath: string;
      outputPath: string;
      originalSizeBytes: number;
      scrubbedSizeBytes: number;
      /** Which metadata categories were removed. */
      stripped: {
        gps: boolean;
        software: boolean;
        timestamps: boolean;
      };
      /** Metadata that remains after scrubbing (non-private fields only). */
      remaining: { key: string; label: string; value: string }[];
      scrubbedAt: string;
      /** Base64-encoded scrubbed image, for the renderer to offer as a download. */
      scrubbedData: string;
    };

// --- Paid feature: password & passphrase generator -------------------------

export interface GeneratedPassword {
  value: string;
  type: "password" | "passphrase";
  /** Estimated bits of entropy. */
  entropyBits: number;
  length: number;
  /** Human-readable crack-time estimates. */
  crackTime: {
    slowHashSeconds: number;
    fastHashSeconds: number;
    assumption: string;
  };
  generatedAt: string;
}

// --- Paid feature: QR code safety checker ----------------------------------

export type QrVerdict = "safe" | "caution" | "danger";

export interface QrSafetyCheckResult {
  /** The URL or text decoded from the QR code. */
  content: string;
  /** Whether the content parses as a URL. */
  isUrl: boolean;
  verdict: QrVerdict;
  reasons: string[];
  /** Domains found in the URL, when it parses as one. */
  domains: string[];
  checkedAt: string;
  limitations: string[];
}

// --- Security hardening ----------------------------------------------------

export interface HardeningFinding {
  id: string;
  title: string;
  detail: string;
  severity: "info" | "low" | "medium" | "high";
  category: string;
  /** What applying this fix does. */
  action: string;
  /** Whether this finding is currently applied/fixed. */
  applied: boolean;
}

export interface HardeningAudit {
  checkedAt: string;
  platform: string;
  findings: HardeningFinding[];
  /** Count of findings that are currently not applied. */
  openCount: number;
  limitations: string[];
}

// --- Quiet mode ("shut up") ------------------------------------------------

export interface QuietModeState {
  enabled: boolean;
  /** When enabled, non-critical notifications/alerts are suppressed. */
  since: string | null;
}

export interface ApplyHardeningResult {
  ok: boolean;
  message: string;
  applied: boolean;
}

export interface QuietModeResult {
  enabled: boolean;
  message: string;
}

// --- Firewall & system protection -------------------------------------------

export interface FirewallProfile {
  name: string;
  enabled: boolean | null;
}

export interface FirewallStatus {
  available: boolean;
  profiles: FirewallProfile[];
  note: string;
  /** How the user can change this themselves in OS settings. */
  manageHint: string;
}

export interface FirewallSetResult {
  ok: boolean;
  message: string;
  /** True when the change has taken effect. */
  applied: boolean;
}

export interface TamperProtectionStatus {
  available: boolean;
  /** null when the platform cannot report it. */
  enabled: boolean | null;
  note: string;
  manageHint: string;
}

export interface IntegrityCheck {
  id: string;
  title: string;
  detail: string;
  /** 'ok' = healthy, 'warning' = attention, 'unavailable' = cannot tell. */
  status: "ok" | "warning" | "unavailable";
  /** Where the user can review this themselves. */
  manageHint: string;
}

export interface SystemIntegrityStatus {
  platform: string;
  checkedAt: string;
  checks: IntegrityCheck[];
  /**
   * Plain statement: this app cannot hide itself or block OS settings - that
   * would be malware behaviour. It reports facts and respects user control.
   */
  note: string;
}

// --- Digital Guardian's own antivirus / firewall -----------------------------

export interface OurSignatureEntry {
  sha256: string;
  name: string;
  severity: "malicious" | "suspicious";
  description: string;
  source: string;
  addedAt: string;
}

export interface OurSignatureDatabase {
  version: number;
  updatedAt: string;
  signatures: OurSignatureEntry[];
  /** SHA-256 of the canonical signature set, for update verification. */
  digest: string;
}

export interface OurDetection {
  path: string;
  name: string;
  /** SHA-256 of the scanned file, used for reviewed per-file suppressions. */
  sha256?: string;
  rule: string;
  severity: "malicious" | "suspicious" | "info";
  detail: string;
  source: "signature" | "heuristic";
}

export interface OurScanState {
  state: "idle" | "running" | "completed" | "cancelled" | "error";
  target: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  scanned: number;
  detections: OurDetection[];
  message: string;
  signatureVersion: number;
  signatureCount: number;
  risk: OurRiskAssessment | null;
  canceled: boolean;
}

export interface OurQuarantineEntry {
  id: string;
  originalName: string;
  originalPath: string;
  size: number;
  sha256: string;
  quarantinedAt: string;
  reason: string;
}

export interface OurFirewallRule {
  id: string;
  name: string;
  direction: "in" | "out";
  action: "allow" | "block";
  protocol: "tcp" | "udp" | "any";
  port: number | null;
  remoteAddress: string | null;
  program: string | null;
  enabled: boolean;
  createdAt: string;
}

export interface OurFirewallSyncResult {
  ok: boolean;
  platform: string;
  results: { id: string; name: string; ok: boolean; message: string }[];
  note: string;
}

export interface OurShieldEvent {
  id: string;
  at: string;
  kind: "watcher-started" | "watcher-stopped" | "file-quarantined" | "file-alert" | "scan-error";
  path: string | null;
  detail: string;
}

export interface OurShieldStatus {
  running: boolean;
  watchedPaths: string[];
  autoQuarantine: boolean;
  events: OurShieldEvent[];
  note: string;
}

export interface OurBlockEntry {
  id: string;
  type: "domain" | "ip";
  value: string;
  reason: string;
  addedAt: string;
  enabled: boolean;
}

export interface OurBlockApplyResult {
  ok: boolean;
  platform: string;
  domainsApplied: number;
  ipsApplied: number;
  message: string;
  note: string;
}

export interface OurConnectionMatch {
  address: string;
  port: number | null;
  ruleValue: string;
}

export interface OurEngineStats {
  cachedFiles: number;
  hits: number;
  misses: number;
  concurrency: number;
  rulesVersion: number;
  canceled: boolean;
}

export interface OurSecurityReport {
  generatedAt: string;
  summary: string;
  items: {
    id: string;
    detected: string;
    rule: string;
    why: string;
    confidence: "high" | "medium" | "low";
    recommendedAction: string;
    executed: "quarantined" | "none";
    restoreInstruction: string;
  }[];
  limitations: string[];
}

export interface OurSuppression {
  id: string;
  value: string;
  reason: string;
  createdAt: string;
}

export interface OurSignatureVerification {
  ok: boolean;
  errors: string[];
  count: number;
  digest: string;
}

export interface OurRiskAssessment {
  score: number;
  verdict: "malicious" | "high-risk-review" | "review" | "low" | "no-signals";
  contributors: { rule: string; points: number; severity: "malicious" | "suspicious" | "info" }[];
  summary: string;
}

export interface OurProtectionEvent {
  id: string;
  at: string;
  kind:
    | "service-started" | "service-stopped" | "process-flag" | "network-flag"
    | "persistence-change" | "integrity-change" | "monitor-error";
  detail: string;
  data?: unknown;
}

export interface OurProtectionStatus {
  running: boolean;
  intervalSeconds: number;
  lastRunAt: string | null;
  nextRunAt: string | null;
  processesChecked: number;
  connectionsChecked: number;
  events: OurProtectionEvent[];
  note: string;
}

export type VaultEntryType = "note" | "file";

export interface VaultEntry {
  id: string;
  title: string;
  type: VaultEntryType;
  createdAt: string;
  updatedAt: string;
  /** For notes: the plaintext is never stored - this is null in the list. */
  content: string | null;
  /** For files: original file name. Null for notes. */
  fileName: string | null;
  /** File size in bytes. Null for notes. */
  fileSize: number | null;
  /** Whether the entry can be read back (decryption succeeds). */
  readable: boolean;
}

export interface VaultListResult {
  entries: VaultEntry[];
}

// --- Security center --------------------------------------------------------

export interface SpywareFinding {
  id: string;
  title: string;
  detail: string;
  severity: "info" | "low" | "medium" | "high";
  source: string;
  evidence: string | null;
  recommendedAction: string | null;
}

export interface StartupEntry {
  name: string;
  location: string;
  command: string | null;
}

export interface BrowserExtension {
  browser: string;
  id: string;
  name: string;
  enabled: boolean;
  permissions: string[];
}

export interface SpywareAuditReport {
  checkedAt: string;
  platform: string;
  startupEntries: StartupEntry[];
  extensions: BrowserExtension[];
  findings: SpywareFinding[];
  limitations: string[];
  partial: boolean;
}

export interface BrowserSecuritySetting {
  name: string;
  value: boolean | null;
  detail: string;
}

export interface BrowserSecurityReport {
  checkedAt: string;
  browsers: { name: string; found: boolean; settings: BrowserSecuritySetting[] }[];
  limitations: string[];
}

export interface SecurityProduct {
  name: string;
  enabled: boolean | null;
  upToDate: boolean | null;
  source: string;
}

export interface SecurityProductsReport {
  products: SecurityProduct[];
  available: boolean;
  note: string;
}

export interface PasswordSummary {
  id: string;
  title: string;
  site: string;
  username: string;
  createdAt: string;
  updatedAt: string;
}

export interface PasswordDetail extends PasswordSummary {
  password: string;
  notes: string;
}

export interface LocalAuthStatus {
  available: boolean;
  configured: boolean;
  hint: string | null;
  lockedUntil: number | null;
  attemptsRemaining: number;
  note: string;
}

export interface FileReputationResult {
  hash: string;
  configured: boolean;
  found: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  detectedBy: string[];
  message: string;
}

export interface VaultReadResult {
  id: string;
  title: string;
  type: VaultEntryType;
  /** Plaintext content for notes; null for files. */
  content: string | null;
  /** Original file name for files; null for notes. */
  fileName: string | null;
  /** File data as base64 for files; null for notes. */
  fileData: string | null;
  fileSize: number | null;
  createdAt: string;
  updatedAt: string;
}
