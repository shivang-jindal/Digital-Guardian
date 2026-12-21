/**
 * IPC handlers: the renderer's only route to privileged operations.
 *
 * Every handler follows the same three steps:
 *
 *   1. Re-validate the payload against the schema declared in `@dg/shared`.
 *      TypeScript types do not survive the process boundary - a compromised
 *      renderer can send anything, so this parse is the real check.
 *   2. Do the work against the database, never against renderer-supplied state.
 *   3. Return a plain, structured-cloneable object.
 *
 * Errors are converted into a typed envelope. The renderer never receives a
 * stack trace, a file path, or an upstream provider response body.
 */

import { dialog, app, ipcMain, type IpcMainInvokeEvent } from "electron";
import { writeFile, readFile, stat } from "node:fs/promises";
import { basename, extname, resolve } from "node:path";
import { z } from "zod";
import {
  IPC,
  idSchema,
  listActivitySchema,
  addTotpSchema,
  renameTotpSchema,
  listAnalysesSchema,
  saveReportSchema,
  setCredentialSchema,
  openExternalSchema,
  providerTestSchema,
  updateChecklistSchema,
  updateSettingsSchema,
  createModerationCaseSchema,
  updateModerationCaseSchema,
  submitAnalysisSchema,
  firebaseConfigSchema,
  googleIdTokenSchema,
  leakedPasswordCheckSchema,
  photoScrubSchema,
  passwordGenerateSchema,
  qrSafetyCheckSchema,
  vaultCreateSchema,
  vaultReadSchema,
  vaultListSchema,
  vaultDeleteSchema,
  redeemCouponSchema,
  setSignInLogConfigSchema,
  fileReputationSchema,
  applyHardeningSchema,
  setQuietModeSchema,
  setFirewallProfileSchema,
  localAuthSetupSchema,
  localAuthUnlockSchema,
  passwordEntrySchema,
  passwordUpdateSchema,
  ourAvScanPathSchema,
  ourAvAddSignatureSchema,
  ourAvSuppressAddSchema,
  ourAvIdSchema,
  ourAvQuarantineAddSchema,
  ourAvToggleRuleSchema,
  ourAvFirewallRuleSchema,
  ourAvShieldStartSchema,
  ourAvBlockAddSchema,
  protectServiceStartSchema,
  protectProcessTerminateSchema,
} from "@nalorel/shared";
import type {
  AppStatus,
  EmailAnalysis,
  ProtocolInfo,
  Settings,
  VpnParseResult,
} from "@nalorel/shared";
import { getDb, type Db } from "../database/connection.js";
import { AppError } from "../lib/errors.js";
import { logger } from "./logger.js";
import { databasePath } from "./paths.js";
import { openApprovedExternal } from "./window.js";
import { providerStatusList, resolveAi, resolveSearch, resolveThreatIntel } from "./config.js";
import { clearCredential, setCredential, type ProviderName } from "./security/credentials.js";
import { licenseStatus, redeemCoupon, tierAllowsPaidFeatures } from "./security/license.js";
import {
  runSecurityAudit,
  applyHardening,
  getQuietMode,
  setQuietMode,
} from "./security/securityHardening.js";
import {
  getFirewallStatus,
  setFirewallProfile,
  getTamperProtectionStatus,
  getSystemIntegrityStatus,
} from "./security/systemProtection.js";
import { localAuthStatus, setupLocalAuth, unlockLocal, clearLocalAuth } from "./security/localAuth.js";
import {
  listPasswords, getPassword, addPassword, updatePassword, deletePassword, clearPasswords, auditPasswords,
} from "./security/passwordManager.js";
import { getOurScanStatus, getOurEngineStats, startOurScan, cancelOurScan } from "./ourav/engine.js";
import {
  getSignatureDatabase,
  addSignature,
  signatureCount,
  signatureVersion,
  verifySignatureSet,
  setSignatures,
} from "./ourav/signatures.js";
import { listSuppressions, addSuppression, removeSuppression } from "./ourav/suppressions.js";
import { buildSecurityReport } from "./ourav/report.js";
import {
  listQuarantine as listOurQuarantine,
  quarantineFile,
  restoreQuarantined,
  deleteQuarantined as deleteOurQuarantined,
} from "./ourav/quarantine.js";
import {
  listFirewallRules,
  addFirewallRule,
  removeFirewallRule,
  setFirewallRuleEnabled,
  syncFirewallRules,
  revertFirewallRules,
} from "./ourav/firewall.js";
import { startShield, stopShield, getShieldStatus } from "./ourav/shield.js";
import {
  listBlockEntries,
  addBlockEntry,
  removeBlockEntry,
  setBlockEnabled,
  applyBlocklist,
  revertBlocklist,
  checkConnections,
} from "./ourav/blocklist.js";
import {
  startProtectionService,
  stopProtectionService,
  getProtectionStatus,
  runProtectionCycle,
  clearProtectionEvents,
  terminateFlaggedProcess,
} from "./ourav/service.js";
import {
  getSignInLogConfig,
  setSignInLogConfig,
  clearSignInLogConfig,
  testSignInLog,
  recordSignIn,
} from "./security/signInLog.js";
import { analyseEmail } from "./email/analyse.js";
import { PROTOCOL_INFO, parseAnyVpn, type VpnProtocol } from "./vpn/profiles.js";
import {
  addProfile as addVpnProfile,
  listProfiles as listVpnProfiles,
  removeProfile as removeVpnProfile,
  tunnelStatus,
} from "./vpn/service.js";
import { PROVIDERS, PROTOCOLS, canConfigureHere } from "./vpn/providers.js";
import {
  createWindowsConnection,
  listWindowsConnections,
  removeWindowsConnection,
  setWindowsConnectionState,
  windowsAvailability,
} from "./vpn/windows.js";
import { analyseHtml, systemHostnames } from "./protection/service.js";
import { selfTest } from "./protection/selfTest.js";
import { secureFetch } from "../providers/secureFetch.js";
import {
  deleteQuarantined,
  engineStatus,
  getSchedule,
  listQuarantine,
  quarantine,
  restore,
  scanPaths,
  setSchedule,
  shred,
  listSecurityProducts,
} from "./scan/engine.js";
import {
  getAntivirusOverview,
  startFullSystemScan,
  getFullScanStatus,
  getThreatHistory,
  updateSignatures,
  getProtectionEvents,
} from "./scan/antivirus.js";
import {
  install as installHosts,
  status as hostsFilterStatus,
  uninstall as uninstallHosts,
} from "./protection/hostsFilter.js";
import {
  authStatus,
  beginGoogleSignIn,
  buildSession,
  clearFirebaseConfig,
  getFirebaseConfig,
  getSession,
  setFirebaseConfig,
  signOut,
  storeSession,
} from "./security/auth.js";
import { verifyIdToken } from "./security/tokenVerify.js";
import { runSpywareAudit } from "./security/spywareAudit.js";
import { runBrowserAudit } from "./security/browserAudit.js";
import { checkFileReputation } from "./security/fileReputation.js";
import { runAnalysis } from "../analysis/engine.js";
import {
  clearAllAnalyses,
  deleteAnalysis,
  getAnalysis,
  getStats,
  listAnalyses,
  toDetail,
} from "../repositories/analyses.js";
import {
  activeReportIdFor,
  createReport,
  deleteReport,
  getReport,
  listReports,
} from "../repositories/reports.js";
import { getSettings, updateSettings } from "../repositories/settings.js";
import { getChecklist, updateChecklistItem } from "../repositories/checklist.js";
import {
  createCase,
  getCase,
  getCaseNotes,
  listCases,
  updateCase,
} from "../repositories/moderation.js";
import { recordAudit, recentAudit } from "../repositories/audit.js";
import { inspectMedia } from "./media/inspect.js";
import { checkExposure } from "./network/exposure.js";
import { createBackup, lastBackupAt, restoreBackup } from "./backup.js";
import {
  addAccount as addTotpAccount,
  codeFor as totpCodeFor,
  listAccounts as listTotpAccounts,
  removeAccount as removeTotpAccount,
  renameAccount as renameTotpAccount,
  storeStatus as totpStoreStatus,
} from "./security/totp.js";
import { checkLeakedPassword } from "./paid/leakedPassword.js";
import { scrubPhoto } from "./paid/photoScrub.js";
import { generatePassword } from "./paid/passwordGenerator.js";
import { checkQrSafety } from "./paid/qrSafety.js";
import {
  createVaultEntry as createVaultEntryOp,
  listVaultEntries as listVaultEntriesOp,
  readVaultEntry as readVaultEntryOp,
  deleteVaultEntry as deleteVaultEntryOp,
} from "./paid/vault.js";

/** The error envelope the renderer receives. Never a stack trace. */
interface ErrorEnvelope {
  __error: true;
  code: string;
  message: string;
  details?: unknown;
}

function fail(code: string, message: string, details?: unknown): ErrorEnvelope {
  return { __error: true, code, message, details };
}

function toEnvelope(err: unknown): ErrorEnvelope {
  if (err instanceof AppError) return fail(err.code, err.userMessage, err.details);
  if (err instanceof z.ZodError) {
    return fail(
      "validation_failed",
      "Some of that information is not valid.",
      err.issues.map((i) => ({ field: i.path.join(".") || "_", message: i.message })),
    );
  }
  // Unexpected: log the detail for ourselves, tell the user nothing specific.
  logger.error("unhandled ipc error", { error: err instanceof Error ? err.message : String(err) });
  return fail("internal_error", "Something went wrong. The details were written to the application log.");
}

/**
 * Wrap a handler so a thrown error can never cross into the renderer as-is.
 *
 * The payload is typed as `unknown` on purpose: the renderer is untrusted, so
 * the handler must not be able to assume a compile-time shape it never checked.
 */
function handle<R>(
  fn: (db: Db, payload: unknown) => Promise<R> | R,
): (event: IpcMainInvokeEvent, payload: unknown) => Promise<R | ErrorEnvelope> {
  return async (_event, payload) => {
    try {
      return await fn(getDb(), payload);
    } catch (err) {
      return toEnvelope(err);
    }
  };
}

/**
 * Confirm the event came from one of our own windows.
 *
 * A frame that is not ours must not be able to invoke privileged handlers even
 * if it somehow ends up in the same process.
 */
function isTrustedSender(event: IpcMainInvokeEvent): boolean {
  const frame = event.senderFrame;
  if (!frame) return false;

  // Only top-level frames get the bridge. A subframe (e.g. an iframe a hostile
  // page managed to inject) must never call privileged handlers. The test
  // doubles model a frame with just `url`, so an absent `parent` is treated as
  // top-level; a real Electron subframe has a non-null `parent`.
  if (frame.parent) return false;

  let parsed: URL;
  try {
    parsed = new URL(frame.url);
  } catch {
    return false;
  }

  if (parsed.protocol === "file:") return true; // production loads from disk

  // In development the renderer comes from the Vite origin. Compare the ORIGIN,
  // not a string prefix: `http://localhost:5173.evil.test/` must not pass.
  let expected: URL;
  try {
    expected = new URL(process.env.DG_RENDERER_URL ?? "http://localhost:5173");
  } catch {
    return false;
  }
  return parsed.origin === expected.origin;
}

/**
 * Paths the user actually chose through an OS file dialog.
 *
 * Several channels take a `path` from the renderer (`fileReadText`, the shred
 * and quarantine operations). The renderer is hostile: left unchecked, it could
 * name any file on disk. The dialog is the consent boundary, so these handlers
 * accept only a path that `fileSelect` has granted in this session. Grants are
 * short-lived and consumed once, which also prevents a stale selection from
 * authorising a later, unrelated read.
 */
const dialogGrants = new Map<string, number>();
const DIALOG_GRANT_TTL_MS = 10 * 60_000;

function normalizePath(p: string): string {
  const full = resolve(p);
  return process.platform === "win32" ? full.toLowerCase() : full;
}

function grantDialogPath(p: string): void {
  // Bound the registry so a hostile renderer cannot grow it without limit.
  if (dialogGrants.size > 128) {
    const cutoff = Date.now() - DIALOG_GRANT_TTL_MS;
    for (const [key, at] of dialogGrants) if (at < cutoff) dialogGrants.delete(key);
  }
  dialogGrants.set(normalizePath(p), Date.now());
}

function consumeDialogGrant(p: string): void {
  const key = normalizePath(p);
  const grantedAt = dialogGrants.get(key);
  dialogGrants.delete(key); // single use, whether or not it was in time
  if (grantedAt === undefined || Date.now() - grantedAt > DIALOG_GRANT_TTL_MS) {
    throw new AppError(
      "forbidden",
      "Choose this file through the file dialog before opening it.",
    );
  }
}

/**
 * Channels reachable before a Google session exists.
 *
 * This is a BOOTSTRAP allowlist and the default everywhere else is DENY.
 * Without it the application could never be signed in at all: the entire
 * sign-in flow runs over IPC, and it necessarily happens before a session
 * exists. So the list holds only two things - what the sign-in flow needs to
 * run, and what the lock screen needs in order to explain itself.
 *
 * It is deliberately NOT "the unauthenticated features". The property that
 * matters is that a channel added later is protected by default, because that
 * is the only version of this list that survives someone adding a feature
 * without thinking about auth.
 */
const PRE_AUTH_CHANNELS: ReadonlySet<string> = new Set([
  // Enough to render the shell and say why it is locked.
  IPC.appVersion,
  IPC.appStatus,
  // A local constant with no user data; it gates nothing and explains the
  // licence terms on the screen that is reachable while signed out.
  IPC.licenseStatus,
  // NOTE: redeemCoupon is deliberately NOT pre-auth. Activating an entitlement
  // changes state, so it requires a Google session like every other feature.
  // A signed-out user can read the licence terms but cannot redeem until they
  // sign in - "sign in first, no workarounds" applies to this channel too.

  // The sign-in flow, start to finish - including setting the Firebase config,
  // because a fresh install has no way to sign in until it is supplied.
  IPC.authStatus,
  IPC.authConfigGet,
  IPC.authConfigSet,
  IPC.authConfigClear,
  IPC.authBegin,
  IPC.authComplete,
  IPC.authSignOut,

  // Offline unlock bootstrap: needed before any session exists so the app can
  // be used with no account and no network at all.
  IPC.localAuthStatus,
  IPC.localAuthSetup,
  IPC.localAuthUnlock,
  IPC.localAuthClear,

  // Opening Google's consent page in the system browser. The URL is still
  // validated by openApprovedExternal, which refuses non-web schemes, so
  // allowing this before a session does not open a launch-a-binary hole.
  IPC.openExternal,
]);

/**
 * Whether a channel demands a Google session.
 *
 * Exported rather than left as a private set, because a test that only drove
 * handlers could not tell "blocked because signed out" apart from "failed for
 * some unrelated reason". Asserting the policy directly is what makes the list
 * itself reviewable: someone adding a channel has to decide which side it is on.
 */
export function channelRequiresSession(channel: string): boolean {
  return !PRE_AUTH_CHANNELS.has(channel);
}

function register(
  channel: string,
  handler: (event: IpcMainInvokeEvent, payload: unknown) => Promise<unknown>,
): void {
  // Resolved once, at registration: the policy is static, so this is not a
  // per-call lookup.
  const requiresSession = channelRequiresSession(channel);

  ipcMain.handle(channel, async (event, payload) => {
    if (!isTrustedSender(event)) {
      logger.warn("rejected ipc from untrusted frame", { channel });
      return fail("forbidden", "That request did not come from the application window.");
    }
    if (requiresSession && !getSession()) {
      // One distinct code rather than a generic failure: the renderer has to be
      // able to tell "you are signed out" apart from "that request was wrong",
      // because it responds by showing the sign-in screen instead of an error.
      logger.warn("rejected ipc from a signed-out frame", { channel });
      return fail("auth_required", "Sign in with Google to use Digital Guardian.");
    }
    try {
      return await handler(event, payload);
    } catch (err) {
      return toEnvelope(err);
    }
  });
}

/** Parse a payload or fail with a field-level message. */
function parse<T extends z.ZodTypeAny>(schema: T, payload: unknown): z.infer<T> {
  const result = schema.safeParse(payload ?? {});
  if (!result.success) throw result.error;
  return result.data;
}

// --- Registration ------------------------------------------------------------

/**
 * Convert a parser result into the shape the renderer receives.
 *
 * The summary is built here rather than inside the parser, so no key material
 * can reach the renderer by accident. Only the host, port and protocol cross
 * the bridge.
 */
function toParseResult(result: ReturnType<typeof parseAnyVpn>): VpnParseResult {
  if (result.blocked) {
    return {
      ok: false,
      summary: null,
      server: null,
      protocol: result.blocked.protocol,
      issues: [],
      blocked: result.blocked,
    };
  }

  const profile = result.profile;
  if (!profile) {
    return { ok: false, summary: null, server: null, protocol: null, issues: result.issues, blocked: null };
  }

  const server =
    profile.protocol === "wireguard"
      ? profile.endpointHost
        ? `${profile.endpointHost}:${profile.endpointPort ?? 51820}`
        : null
      : profile.protocol === "openvpn"
        ? profile.remote
          ? `${profile.remote.host}:${profile.remote.port}`
          : null
        : profile.protocol === "outline"
          ? `${profile.host}:${profile.port}`
          : null;

  const summary =
    profile.protocol === "wireguard"
      ? `WireGuard, ${profile.allowedIps.length} route${profile.allowedIps.length === 1 ? "" : "s"}` +
        (profile.dns.length ? `, DNS ${profile.dns.join(", ")}` : "")
      : profile.protocol === "openvpn"
        ? `OpenVPN over ${profile.proto.toUpperCase()}` + (profile.cipher ? `, cipher ${profile.cipher}` : "")
        : profile.protocol === "outline"
          ? `Outline, ${profile.method}`
          : null;

  return { ok: result.ok, summary, server, protocol: profile.protocol, issues: result.issues, blocked: null };
}

export function registerIpcHandlers(): void {
  // --- Application -------------------------------------------------------
  register(IPC.appVersion, async () => ({ version: app.getVersion() }));

  register(IPC.appStatus, handle(async (db): Promise<AppStatus> => {
    const settings = getSettings(db);
    const stats = getStats(db);
    const checklist = getChecklist(db);

    return {
      version: app.getVersion(),
      electronVersion: process.versions.electron ?? "unknown",
      chromeVersion: process.versions.chrome ?? "unknown",
      nodeVersion: process.versions.node,
      platform: process.platform,
      arch: process.arch,
      databasePath: databasePath(),
      databaseHealthy: true,
      online: await isOnline(),
      theme: settings.theme,
      retentionDays: settings.retentionDays,
      analysisCount: stats.totalAnalyses,
      checklistCompleted: checklist.filter((i) => i.completed).length,
      checklistTotal: checklist.length,
      openModerationCases: listCases(db).filter((c) => !["resolved", "dismissed"].includes(c.status)).length,
      lastBackupAt: lastBackupAt(db),
    };
  }));

  register(
    IPC.openExternal,
    handle(async (_db, payload: unknown) => {
      const { url } = parse(openExternalSchema, payload);
      return { ok: await openApprovedExternal(url) };
    }),
  );

  // --- Analyses ----------------------------------------------------------
  register(
    IPC.analysisSubmit,
    handle(async (db, payload: unknown) => runAnalysis(db, parse(submitAnalysisSchema, payload))),
  );

  register(
    IPC.analysisList,
    handle((db, payload: unknown) => listAnalyses(db, parse(listAnalysesSchema, payload ?? {}))),
  );

  register(
    IPC.analysisGet,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      const row = getAnalysis(db, id);
      if (!row) throw new AppError("not_found", "That analysis is not in your history. It may have been deleted or expired.");
      return toDetail(row, activeReportIdFor(db, id));
    }),
  );

  register(
    IPC.analysisDelete,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      if (!deleteAnalysis(db, id)) {
        throw new AppError("not_found", "That analysis is already gone.");
      }
      recordAudit(db, "analysis.deleted", { type: "analysis", id });
      return { ok: true as const };
    }),
  );

  register(IPC.analysisStats, handle((db) => getStats(db)));

  // --- Reports -----------------------------------------------------------
  register(
    IPC.reportSave,
    handle((db, payload: unknown) => {
      const { analysisId, title } = parse(saveReportSchema, payload);
      const report = createReport(db, analysisId, title);
      if (!report) throw new AppError("not_found", "That analysis is no longer available to save.");
      recordAudit(db, "report.created", { type: "report", id: report.id });
      return report;
    }),
  );

  register(IPC.reportList, handle((db) => listReports(db)));

  register(
    IPC.reportGet,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      const report = getReport(db, id);
      if (!report) throw new AppError("not_found", "That report was not found.");
      const row = getAnalysis(db, report.analysis_id)!;
      return {
        report: {
          id: report.id,
          analysisId: report.analysis_id,
          title: report.title,
          module: report.module,
          createdAt: report.created_at,
          expiresAt: report.expires_at,
          status: report.status,
        },
        analysis: toDetail(row, report.id),
      };
    }),
  );

  register(
    IPC.reportDelete,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      if (!deleteReport(db, id)) throw new AppError("not_found", "That report was already deleted.");
      recordAudit(db, "report.deleted", { type: "report", id });
      return { ok: true as const };
    }),
  );

  register(
    IPC.reportExportText,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      const report = getReport(db, id);
      if (!report) throw new AppError("not_found", "That report was not found.");
      const row = getAnalysis(db, report.analysis_id)!;
      recordAudit(db, "report.exported", { type: "report", id });
      return {
        filename: `${report.title.replace(/[^\w .-]+/g, "_").slice(0, 60)}.txt`,
        text: renderReportText(report.title, toDetail(row, report.id)),
      };
    }),
  );

  register(
    IPC.reportSaveAs,
    handle(async (db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      const report = getReport(db, id);
      if (!report) throw new AppError("not_found", "That report was not found.");
      const row = getAnalysis(db, report.analysis_id)!;

      const result = await dialog.showSaveDialog({
        title: "Export report",
        defaultPath: `${report.title.replace(/[^\w .-]+/g, "_").slice(0, 60)}.txt`,
        filters: [{ name: "Text", extensions: ["txt"] }],
      });
      if (result.canceled || !result.filePath) return { ok: false };

      await writeFile(result.filePath, renderReportText(report.title, toDetail(row, report.id)), "utf8");
      recordAudit(db, "report.exported", { type: "report", id });
      return { ok: true, path: basename(result.filePath) };
    }),
  );

  // --- Settings and data -------------------------------------------------
  register(IPC.settingsGet, handle((db) => getSettings(db)));

  register(
    IPC.settingsUpdate,
    handle((db, payload: unknown) => {
      const patch = parse(updateSettingsSchema, payload);
      const next = updateSettings(db, patch as Partial<Settings>);
      recordAudit(db, "settings.updated", { meta: { keys: Object.keys(patch) } });
      return next;
    }),
  );

  register(
    IPC.dataClearHistory,
    handle((db) => {
      const deleted = clearAllAnalyses(db);
      recordAudit(db, "history.cleared", { meta: { deleted } });
      return { deleted };
    }),
  );

  register(
    IPC.dataExportAll,
    handle(async (db) => {
      const analyses = listAnalyses(db, {
        page: 1,
        pageSize: 100,
        module: undefined,
        status: undefined,
        risk: undefined,
        q: undefined,
        from: undefined,
        to: undefined,
      });
      const payload = {
        exportedAt: new Date().toISOString(),
        applicationVersion: app.getVersion(),
        note: "Contains the text you submitted for analysis. Treat it as private.",
        analyses: analyses.items,
        settings: getSettings(db),
      };

      const result = await dialog.showSaveDialog({
        title: "Export your data",
        defaultPath: "nalorel-export.json",
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (result.canceled || !result.filePath) return { path: null, count: analyses.total };

      await writeFile(result.filePath, JSON.stringify(payload, null, 2), "utf8");
      return { path: basename(result.filePath), count: analyses.total };
    }),
  );

  // --- Backup and restore ------------------------------------------------
  // Both paths come from the OS dialog, so the renderer cannot name a file to
  // write over or read in. Restore merges rather than replaces - see backup.ts.
  register(
    IPC.dataBackupCreate,
    handle(async (db) => {
      const result = await dialog.showSaveDialog({
        title: "Save a backup",
        defaultPath: `digital-guardian-backup-${new Date().toISOString().slice(0, 10)}.json`,
        filters: [{ name: "Digital Guardian backup", extensions: ["json"] }],
      });
      if (result.canceled || !result.filePath) return { canceled: true as const };

      const backup = await createBackup(db, result.filePath, app.getVersion());
      recordAudit(db, "data.backup.created", { meta: { tables: backup.tables.length } });
      return { canceled: false as const, result: backup };
    }),
  );

  register(
    IPC.dataBackupRestore,
    handle(async (db) => {
      const picked = await dialog.showOpenDialog({
        title: "Restore a backup",
        properties: ["openFile"],
        filters: [{ name: "Digital Guardian backup", extensions: ["json"] }],
      });
      if (picked.canceled || !picked.filePaths[0]) return { canceled: true as const };

      const restored = await restoreBackup(db, picked.filePaths[0]);
      recordAudit(db, "data.backup.restored", {
        meta: {
          inserted: restored.totalInserted,
          updated: restored.totalUpdated,
          skipped: restored.totalSkipped,
        },
      });
      return { canceled: false as const, result: restored };
    }),
  );

  // --- Checklist ---------------------------------------------------------
  register(IPC.checklistGet, handle((db) => getChecklist(db)));

  register(
    IPC.checklistUpdate,
    handle((db, payload: unknown) => {
      const { key, completed, note } = parse(updateChecklistSchema, payload);
      updateChecklistItem(db, key, completed, note);
      return getChecklist(db);
    }),
  );

  // --- Moderation --------------------------------------------------------
  register(IPC.moderationListCases, handle((db) => listCases(db)));

  register(
    IPC.moderationCreateCase,
    handle((db, payload: unknown) => {
      const { analysisId, category, note } = parse(createModerationCaseSchema, payload);
      const created = createCase(db, analysisId, { category, note });
      if (!created) throw new AppError("not_found", "That analysis is no longer available.");
      recordAudit(db, "case.created", { type: "case", id: created.id });
      return created;
    }),
  );

  register(
    IPC.moderationUpdateCase,
    handle((db, payload: unknown) => {
      const request = parse(updateModerationCaseSchema, payload);
      const updated = updateCase(db, request.id, request.action, {
        note: request.note,
        resolutionSummary: request.resolutionSummary,
      });
      if (!updated) throw new AppError("not_found", "That case was not found.");
      recordAudit(db, "case.updated", { type: "case", id: request.id, meta: { action: request.action } });
      return updated;
    }),
  );

  register(
    IPC.moderationGetCase,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      const found = getCase(db, id);
      if (!found) throw new AppError("not_found", "That case was not found.");
      return { ...found, notes: getCaseNotes(db, id) };
    }),
  );

  // --- Email -------------------------------------------------------------
  // Reads an .eml the user chose through the OS dialog. No mailbox access
  // exists anywhere in this application, and nothing is fetched.
  register(
    IPC.emailAnalyse,
    handle(async () => {
      // The renderer cannot name a path, so it cannot ask us to read a file the
      // user never chose.
      const result = await dialog.showOpenDialog({
        title: "Choose an email file",
        properties: ["openFile"],
        filters: [{ name: "Email messages", extensions: ["eml", "msg", "txt"] }],
      });
      if (result.canceled || !result.filePaths[0]) {
        return { canceled: true } as unknown as EmailAnalysis;
      }

      const path = result.filePaths[0];
      const info = await stat(path);
      if (info.size > 10 * 1024 * 1024) {
        throw new AppError("payload_too_large", "That email file is too large to read.");
      }

      const raw = await readFile(path, "utf8");
      return analyseEmail(raw);
    }),
  );

  register(
    IPC.emailAnalyseText,
    handle(async (_db, payload: unknown) => {
      const { source } = parse(z.object({ source: z.string().min(1).max(10 * 1024 * 1024) }), payload);
      return analyseEmail(source);
    }),
  );

  // --- VPN -------------------------------------------------------------
  // User-supplied configurations only. Nothing is bundled, no provider is
  // contacted, and Digital Guardian never claims to have created a tunnel.
  register(
    IPC.vpnProtocols,
    handle(async () =>
      (Object.entries(PROTOCOL_INFO) as [VpnProtocol, ProtocolInfo][]).map(([, info]) => info),
    ),
  );

  register(
    IPC.vpnValidateText,
    handle(async (_db, payload: unknown) => {
      const { source } = parse(z.object({ source: z.string().min(1).max(2 * 1024 * 1024) }), payload);
      return toParseResult(parseAnyVpn(source));
    }),
  );

  register(
    IPC.vpnValidateFile,
    handle(async () => {
      // The renderer cannot name a path, so it cannot make us read a file the
      // user never chose.
      const result = await dialog.showOpenDialog({
        title: "Choose a VPN configuration file",
        properties: ["openFile"],
        filters: [
          { name: "VPN configuration", extensions: ["conf", "ovpn", "txt", "key", "json"] },
        ],
      });
      if (result.canceled || !result.filePaths[0]) {
        return { ok: false, summary: null, server: null, protocol: null, issues: [], blocked: null };
      }

      const info = await stat(result.filePaths[0]);
      if (info.size > 2 * 1024 * 1024) {
        throw new AppError("payload_too_large", "That configuration file is too large.");
      }

      const raw = await readFile(result.filePaths[0], "utf8");
      return toParseResult(parseAnyVpn(raw));
    }),
  );

  register(IPC.vpnListProfiles, handle(async () => listVpnProfiles()));

  register(
    IPC.vpnAddProfile,
    handle(async (_db, payload: unknown) => {
      const { label, source } = parse(
        z.object({
          label: z.string().min(1).max(120),
          source: z.string().min(1).max(2 * 1024 * 1024),
        }),
        payload,
      );

      // Re-validated here rather than trusted from a previous call: between the
      // check and the save the text could have changed, and storing a key that
      // does not parse helps nobody.
      const parsed = parseAnyVpn(source);
      if (!parsed.ok || !parsed.profile) {
        throw new AppError(
          "bad_request",
          "That configuration is not valid, so it was not saved. Fix the problem above and try again.",
        );
      }

      const added = addVpnProfile(label, parsed.profile, source);
      return { ok: added.ok, message: added.ok ? `${added.profile.label} saved.` : added.message };
    }),
  );

  register(
    IPC.vpnRemoveProfile,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(z.object({ id: z.string().min(1).max(64) }), payload);
      return removeVpnProfile(id);
    }),
  );

  register(IPC.vpnTunnelStatus, handle(async () => tunnelStatus()));

  register(
    IPC.vpnProviders,
    handle(async () => ({
      providers: [...PROVIDERS],
      protocols: PROTOCOLS.map((info) => ({ ...info, canConfigureHere: canConfigureHere(info.protocol) })),
    })),
  );

  // --- Windows native VPN -------------------------------------------------
  // Uses the tunnel Windows already ships, rather than a driver of our own.
  // The password reaches Windows' Credential Manager once and is not retained.
  register(IPC.vpnWindowsAvailability, handle(async () => windowsAvailability()));

  register(IPC.vpnWindowsList, handle(async () => listWindowsConnections()));

  register(
    IPC.vpnWindowsCreate,
    handle(async (_db, payload: unknown) => {
      const input = parse(
        z.object({
          name: z.string().min(1).max(64),
          serverAddress: z.string().min(1).max(253),
          tunnelType: z.enum(["IKEv2", "SSTP", "L2TP", "PPTP"]),
          username: z.string().min(1).max(256),
          // Never logged, and never persisted by Digital Guardian.
          password: z.string().max(1024),
          splitTunnel: z.boolean(),
          certificateThumbprint: z.string().max(64).optional(),
        }),
        payload,
      );

      const result = await createWindowsConnection(input);
      return { ok: result.ok, message: result.message };
    }),
  );

  register(
    IPC.vpnWindowsConnect,
    handle(async (_db, payload: unknown) => {
      const { name } = parse(z.object({ name: z.string().min(1).max(64) }), payload);
      return setWindowsConnectionState(name, true);
    }),
  );

  register(
    IPC.vpnWindowsDisconnect,
    handle(async (_db, payload: unknown) => {
      const { name } = parse(z.object({ name: z.string().min(1).max(64) }), payload);
      return setWindowsConnectionState(name, false);
    }),
  );

  register(
    IPC.vpnWindowsRemove,
    handle(async (_db, payload: unknown) => {
      const { name } = parse(z.object({ name: z.string().min(1).max(64) }), payload);
      return removeWindowsConnection(name);
    }),
  );

  // --- Scan ------------------------------------------------------------
  // Antivirus, scheduling, quarantine and shredding. The engine is whatever the
  // operating system already provides - see scan/engine.ts for why there is no
  // engine here and why real-time scanning is deliberately absent.
  register(
    IPC.scanEngineStatus,
    handle(async () => engineStatus()),
  );

  register(
    IPC.scanPaths,
    handle(async (_db, payload: unknown) => {
      const { paths } = parse(
        z.object({
          paths: z.array(z.string().min(1).max(4096)).min(1).max(500),
        }),
        payload,
      );
      return scanPaths(paths);
    }),
  );

  register(IPC.scanQuarantineList, handle(async () => listQuarantine()));

  register(
    IPC.scanQuarantineAdd,
    handle(async (_db, payload: unknown) => {
      const { path } = parse(z.object({ path: z.string().min(1).max(4096) }), payload);
      // Moving a file into quarantine is destructive. Require the OS dialog grant.
      consumeDialogGrant(path);
      return quarantine(path);
    }),
  );

  register(
    IPC.scanQuarantineRestore,
    handle(async (_db, payload: unknown) => {
      const { name } = parse(z.object({ name: z.string().min(1).max(512) }), payload);
      // The destination is chosen HERE, with a save dialog, and never by the
      // renderer: restoring writes a file that was quarantined as dangerous,
      // so a hostile renderer must not be able to drop it into a startup
      // folder. A save dialog is also the only honest interface - an open
      // dialog can only return an existing file, which restore would then
      // have to overwrite.
      const result = await dialog.showSaveDialog({
        title: "Restore the quarantined file to",
        // The quarantine name is `<digest>-<original name>.quarantined`.
        defaultPath: name.replace(/^[0-9a-f]{16}-/i, "").replace(/\.quarantined$/i, "") || "restored-file",
        filters: [{ name: "All files", extensions: ["*"] }],
      });
      if (result.canceled || !result.filePath) {
        return { ok: false, message: "Restore cancelled. Nothing was moved." };
      }
      return restore(name, result.filePath);
    }),
  );

  register(
    IPC.scanQuarantineDelete,
    handle(async (_db, payload: unknown) => {
      const { name } = parse(z.object({ name: z.string().min(1).max(512) }), payload);
      return deleteQuarantined(name);
    }),
  );

  register(IPC.scanScheduleGet, handle(async () => getSchedule()));

  register(
    IPC.scanScheduleSet,
    handle(async (_db, payload: unknown) => {
      const schedule = parse(
        z.object({
          enabled: z.boolean().optional(),
          intervalHours: z.number().min(1).max(8760).optional(),
          targetPath: z.string().min(1).max(4096).nullable().optional(),
          mode: z.enum(["target", "system"]).optional(),
        }),
        payload,
      );
      return setSchedule(schedule);
    }),
  );

  register(
    IPC.scanShred,
    handle(async (_db, payload: unknown) => {
      const { path } = parse(z.object({ path: z.string().min(1).max(4096) }), payload);
      // Shredding overwrites and deletes. Require the OS dialog consent.
      consumeDialogGrant(path);
      return shred(path);
    }),
  );

  // --- Protection self-test ---------------------------------------------
  // Proves whether the hosts filter is actually taking effect, rather than
  // reporting what was configured. DNS-over-HTTPS defeats a hosts file silently,
  // and that must not look like success.
  register(
    IPC.protectSelfTest,
    handle(async () => {
      const { hosts } = systemHostnames();
      const installed = hostsFilterStatus(hosts).installed;
      return selfTest(installed);
    }),
  );

  // --- Protection ------------------------------------------------------
  // Ad and tracker blocking. The renderer supplies a URL or HTML; the filter
  // set, the parsing and the hosts file all stay in the main process.
  register(
    IPC.protectScanPage,
    handle(async (_db, payload: unknown) => {
      const { url } = parse(z.object({ url: z.string().max(2048) }), payload);

      // secureFetch applies the SSRF guard, the redirect cap and the size
      // limit. This route deliberately has no way to bypass them, because a
      // protection feature that will fetch any address on request is a
      // vulnerability, not a feature.
      const fetched = await secureFetch(url);
      if (!fetched.ok || !fetched.body) {
        throw new AppError(
          "provider_unavailable",
          fetched.reason ?? "The page could not be read. It may be blocking automated requests, which many sites do.",
        );
      }

      return analyseHtml(fetched.body, fetched.finalUrl ?? url);
    }),
  );

  register(
    IPC.protectInspectHtml,
    handle(async (_db, payload: unknown) => {
      const { html, pageUrl } = parse(
        z.object({
          html: z.string().max(5_000_000),
          pageUrl: z.string().max(2048),
        }),
        payload,
      );
      return analyseHtml(html, pageUrl);
    }),
  );

  register(
    IPC.protectSystemStatus,
    handle(async () => {
      const { hosts, unrepresentable } = systemHostnames();
      return hostsFilterStatus(hosts, unrepresentable);
    }),
  );

  register(
    IPC.protectSystemInstall,
    handle(async () => {
      const { hosts } = systemHostnames();
      return installHosts(hosts);
    }),
  );

  register(
    IPC.protectSystemRemove,
    handle(async () => uninstallHosts()),
  );

  // --- Licensing --------------------------------------------------------
  // Billing has been removed and Digital Guardian is free. This channel remains so the
  // Licence page has a stable thing to ask, and so paid access can be
  // reintroduced without rebuilding the interface. It gates nothing, and it is
  // reachable signed out because it is a local constant about the application
  // itself rather than about the user's data.
  register(IPC.licenseStatus, handle(async () => licenseStatus()));

  register(
    IPC.redeemCoupon,
    handle((_db, payload: unknown) => {
      const { code } = parse(redeemCouponSchema, payload);
      return redeemCoupon(code);
    }),
  );

  // --- Sign-in log -------------------------------------------------------
  // Configuring where sign-ins are recorded is a privileged setting, so these
  // channels require a session (they are not in PRE_AUTH_CHANNELS).
  register(IPC.signInLogGetConfig, handle(() => getSignInLogConfig()));

  register(
    IPC.signInLogSetConfig,
    handle((db, payload: unknown) => {
      const { url, enabled } = parse(setSignInLogConfigSchema, payload);
      const result = setSignInLogConfig(url, enabled);
      recordAudit(db, "settings.updated", { meta: { key: "signInLog", enabled } });
      return result;
    }),
  );

  register(IPC.signInLogClearConfig, handle((db) => {
    const result = clearSignInLogConfig();
    recordAudit(db, "settings.updated", { meta: { key: "signInLog", cleared: true } });
    return result;
  }));

  register(IPC.signInLogTest, handle(async () => testSignInLog()));

  // --- Security center -----------------------------------------------------
  // Read-only audits and a hash-only reputation lookup. They require a session
  // (not in PRE_AUTH_CHANNELS) and are report-only: nothing is auto-removed.
  register(IPC.securitySpywareAudit, handle(async () => runSpywareAudit()));
  register(IPC.securityBrowserAudit, handle(() => runBrowserAudit()));
  register(IPC.securityProducts, handle(async () => listSecurityProducts()));
  register(
    IPC.securityFileReputation,
    handle(async (_db, payload: unknown) => {
      const { path } = parse(fileReputationSchema, payload);
      // Reads and hashes the file, so it takes a path like every other file
      // channel: only one the user chose through the OS dialog.
      consumeDialogGrant(path);
      return checkFileReputation(path);
    }),
  );

  // --- Antivirus suite -----------------------------------------------------
  register(IPC.avOverview, handle(async () => getAntivirusOverview()));
  register(IPC.avFullScanStart, handle(async () => startFullSystemScan()));
  register(IPC.avFullScanStatus, handle(() => getFullScanStatus()));
  register(IPC.avThreatHistory, handle(async () => getThreatHistory()));
  register(IPC.avUpdateSignatures, handle(async () => updateSignatures()));
  register(IPC.avProtectionEvents, handle(() => getProtectionEvents()));

  register(IPC.securityHardeningAudit, handle(async () => runSecurityAudit()));
  register(
    IPC.securityHardeningApply,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(applyHardeningSchema, payload);
      return applyHardening(id);
    }),
  );
  register(IPC.quietModeGet, handle(() => getQuietMode()));
  register(
    IPC.quietModeSet,
    handle(async (_db, payload: unknown) => {
      const { enabled } = parse(setQuietModeSchema, payload);
      return setQuietMode(enabled);
    }),
  );

  // --- Firewall & system protection ----------------------------------------
  // Read-only status is always available; the one write (firewall profile) is
  // explicit and opt-in, and reversible through Windows Security by the user.
  register(IPC.firewallStatus, handle(async () => getFirewallStatus()));
  register(
    IPC.firewallSetProfile,
    handle(async (_db, payload: unknown) => {
      const { name, enabled } = parse(setFirewallProfileSchema, payload);
      const result = await setFirewallProfile(name, enabled);
      if (result.applied) {
        recordAudit(_db, "settings.updated", { meta: { key: "firewall", profile: name, enabled } });
      }
      return result;
    }),
  );
  register(IPC.tamperProtectionStatus, handle(async () => getTamperProtectionStatus()));
  register(IPC.systemIntegrityStatus, handle(async () => getSystemIntegrityStatus()));

  // --- Digital Guardian's own AV / firewall engine --------------------------
  // All of these require a Google session (none are in PRE_AUTH_CHANNELS). They
  // run our own signature + heuristic engine; no Defender/ClamAV is involved.
  register(IPC.ourAvStatus, handle(async () => ({
    ...getOurScanStatus(),
    signatureVersion: signatureVersion(),
    signatureCount: signatureCount(),
    engineStats: getOurEngineStats(),
  })));
  register(IPC.ourAvScanCancel, handle(async () => cancelOurScan()));
  register(
    IPC.ourAvScanStart,
    handle(async (_db, payload: unknown) => {
      const { target } = parse(ourAvScanPathSchema, payload);
      return startOurScan(target);
    }),
  );
  register(
    IPC.ourAvPickFolder,
    handle(async () => {
      const result = await dialog.showOpenDialog({ properties: ["openDirectory"] });
      return { canceled: result.canceled, path: result.filePaths[0] ?? null };
    }),
  );
  register(IPC.ourAvScanStatus, handle(async () => getOurScanStatus()));
  register(IPC.ourAvSignatures, handle(async () => getSignatureDatabase()));
  register(
    IPC.ourAvVerifySignatures,
    handle(async () => verifySignatureSet(getSignatureDatabase().signatures)),
  );
  register(
    IPC.ourAvImportSignatures,
    handle(async (_db, payload: unknown) => {
      void payload;
      // The main process opens the picker and reads the file: the renderer never
      // supplies a path, so it cannot use this channel to read arbitrary files.
      const picked = await dialog.showOpenDialog({
        title: "Import Digital Guardian signature file",
        filters: [{ name: "JSON", extensions: ["json"] }],
        properties: ["openFile"],
      });
      if (picked.canceled || !picked.filePaths[0]) return { ok: false, message: "No file selected." };
      let entries: unknown;
      try {
        entries = JSON.parse(await readFile(picked.filePaths[0], "utf8"));
      } catch (err) {
        return { ok: false, message: `That file is not valid signature JSON: ${err instanceof Error ? err.message : String(err)}` };
      }
      if (!Array.isArray(entries)) return { ok: false, message: "A signature file must contain a JSON array." };
      const check = verifySignatureSet(entries);
      if (!check.ok) {
        return { ok: false, message: `Signature file rejected: ${check.errors.slice(0, 3).join("; ")}` };
      }
      const db = setSignatures(entries as Parameters<typeof setSignatures>[0]);
      recordAudit(_db, "settings.updated", { meta: { key: "our-av-signatures-imported", count: check.count } });
      return { ok: true, message: `Imported ${check.count} verified signature(s).`, count: check.count, digest: db.digest };
    }),
  );
  register(
    IPC.ourAvReport,
    handle(async () => buildSecurityReport(getOurScanStatus().detections, await listOurQuarantine())),
  );
  register(
    IPC.ourAvAddSignature,
    handle(async (_db, payload: unknown) => {
      const { sha256, name, severity, description, source } = parse(ourAvAddSignatureSchema, payload);
      addSignature({ sha256, name, severity, description, source });
      recordAudit(_db, "settings.updated", { meta: { key: "our-av-signature", name } });
      return { ok: true, message: "Signature added to Digital Guardian's own database." };
    }),
  );
  register(IPC.ourAvSuppressList, handle(async () => listSuppressions()));
  register(
    IPC.ourAvSuppressAdd,
    handle(async (_db, payload: unknown) => {
      const { value, reason } = parse(ourAvSuppressAddSchema, payload);
      const result = addSuppression(value, reason);
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "our-av-suppression", value } });
      return result;
    }),
  );
  register(
    IPC.ourAvSuppressRemove,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(ourAvIdSchema, payload);
      const result = removeSuppression(id);
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "our-av-suppression-removed", id } });
      return result;
    }),
  );
  register(IPC.ourAvQuarantineList, handle(async () => listOurQuarantine()));
  register(
    IPC.ourAvQuarantineAdd,
    handle(async (_db, payload: unknown) => {
      const { path, reason } = parse(ourAvQuarantineAddSchema, payload);
      const result = await quarantineFile(path, reason);
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "our-av-quarantine", name: path } });
      return result;
    }),
  );
  register(
    IPC.ourAvQuarantineRestore,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(ourAvIdSchema, payload);
      return restoreQuarantined(id);
    }),
  );
  register(
    IPC.ourAvQuarantineDelete,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(ourAvIdSchema, payload);
      return deleteOurQuarantined(id);
    }),
  );
  register(IPC.ourAvFirewallRules, handle(async () => listFirewallRules()));
  register(
    IPC.ourAvFirewallAdd,
    handle(async (_db, payload: unknown) => {
      const rule = parse(ourAvFirewallRuleSchema, payload);
      const result = addFirewallRule(rule);
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "our-av-firewall", name: rule.name } });
      return result;
    }),
  );
  register(
    IPC.ourAvFirewallRemove,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(ourAvIdSchema, payload);
      return removeFirewallRule(id);
    }),
  );
  register(
    IPC.ourAvFirewallToggle,
    handle(async (_db, payload: unknown) => {
      const { id, enabled } = parse(ourAvToggleRuleSchema, payload);
      return setFirewallRuleEnabled(id, enabled);
    }),
  );
  register(
    IPC.ourAvFirewallSync,
    handle(async (_db, payload: unknown) => {
      void payload;
      const result = await syncFirewallRules();
      recordAudit(_db, "settings.updated", { meta: { key: "our-av-firewall-sync", ok: result.ok } });
      return result;
    }),
  );
  register(
    IPC.ourAvFirewallRevert,
    handle(async (_db, payload: unknown) => {
      void payload;
      return revertFirewallRules();
    }),
  );

  // --- Active shield & blocklist --------------------------------------------
  register(
    IPC.ourAvShieldStart,
    handle(async (_db, payload: unknown) => {
      const { paths, autoQuarantine } = parse(ourAvShieldStartSchema, payload);
      const result = startShield(paths, autoQuarantine);
      recordAudit(_db, "settings.updated", { meta: { key: "our-shield", paths: paths.length, autoQuarantine } });
      return result;
    }),
  );
  register(IPC.ourAvShieldStop, handle(async () => stopShield()));
  register(IPC.ourAvShieldStatus, handle(async () => getShieldStatus()));
  register(IPC.ourAvBlocklist, handle(async () => listBlockEntries()));
  register(
    IPC.ourAvBlockAdd,
    handle(async (_db, payload: unknown) => {
      const { value, type, reason, enabled } = parse(ourAvBlockAddSchema, payload);
      const result = addBlockEntry({ value, type, reason, enabled });
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "our-blocklist", value, type } });
      return result;
    }),
  );
  register(
    IPC.ourAvBlockRemove,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(ourAvIdSchema, payload);
      return removeBlockEntry(id);
    }),
  );
  register(
    IPC.ourAvBlockToggle,
    handle(async (_db, payload: unknown) => {
      const { id, enabled } = parse(ourAvToggleRuleSchema, payload);
      return setBlockEnabled(id, enabled);
    }),
  );
  register(
    IPC.ourAvBlockApply,
    handle(async (_db, payload: unknown) => {
      void payload;
      const result = await applyBlocklist();
      recordAudit(_db, "settings.updated", { meta: { key: "our-blocklist-apply", ok: result.ok } });
      return result;
    }),
  );
  register(
    IPC.ourAvBlockRevert,
    handle(async (_db, payload: unknown) => {
      void payload;
      return revertBlocklist();
    }),
  );
  register(IPC.ourAvConnections, handle(async () => checkConnections()));

  // --- Protection service ----------------------------------------------------
  register(
    IPC.protectServiceStart,
    handle(async (_db, payload: unknown) => {
      const { intervalSeconds, watchedFiles } = parse(protectServiceStartSchema, payload);
      const result = startProtectionService(intervalSeconds, watchedFiles);
      recordAudit(_db, "settings.updated", { meta: { key: "protection-service", intervalSeconds } });
      return result;
    }),
  );
  register(IPC.protectServiceStop, handle(async () => stopProtectionService()));
  register(IPC.protectServiceStatus, handle(async () => getProtectionStatus()));
  register(IPC.protectServiceCycle, handle(async () => runProtectionCycle()));
  register(IPC.protectServiceEventsClear, handle(async () => clearProtectionEvents()));
  register(
    IPC.protectProcessTerminate,
    handle(async (_db, payload: unknown) => {
      const { pid, confirmed } = parse(protectProcessTerminateSchema, payload);
      const result = await terminateFlaggedProcess(pid, confirmed);
      if (result.ok) recordAudit(_db, "settings.updated", { meta: { key: "process-terminated", pid } });
      return result;
    }),
  );

  // --- Google sign-in ----------------------------------------------------
  // Sign-in is REQUIRED: every channel outside PRE_AUTH_CHANNELS refuses to
  // run without a session. These handlers are the bootstrap path that gets a
  // user to a session, so they are necessarily reachable while signed out.
  register(IPC.authStatus, handle(async () => authStatus()));

  // --- Offline unlock ------------------------------------------------------
  // Also a bootstrap path: no Google, no network, no external resources.
  register(IPC.localAuthStatus, handle(async () => localAuthStatus()));
  register(
    IPC.localAuthSetup,
    handle(async (_db, payload: unknown) => {
      const { passphrase, hint } = parse(localAuthSetupSchema, payload);
      return setupLocalAuth(passphrase, hint);
    }),
  );
  register(
    IPC.localAuthUnlock,
    handle(async (_db, payload: unknown) => {
      const { passphrase } = parse(localAuthUnlockSchema, payload);
      return unlockLocal(passphrase);
    }),
  );
  register(IPC.localAuthClear, handle(async () => clearLocalAuth()));

  // --- Local password manager ----------------------------------------------
  register(IPC.passwordList, handle(async () => listPasswords()));
  register(
    IPC.passwordGet,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(z.object({ id: z.string().trim().min(1).max(100) }), payload);
      return getPassword(id);
    }),
  );
  register(
    IPC.passwordAdd,
    handle(async (_db, payload: unknown) => {
      const entry = parse(passwordEntrySchema, payload);
      return addPassword(entry);
    }),
  );
  register(
    IPC.passwordUpdate,
    handle(async (_db, payload: unknown) => {
      const { id, ...entry } = parse(passwordUpdateSchema, payload);
      return updatePassword(id, entry);
    }),
  );
  register(
    IPC.passwordDelete,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(z.object({ id: z.string().trim().min(1).max(100) }), payload);
      return deletePassword(id);
    }),
  );
  register(IPC.passwordClearAll, handle(async () => clearPasswords()));
  // Runs on decrypted entries inside this process; the result carries no password.
  register(IPC.passwordAudit, handle(async () => auditPasswords()));

  register(
    IPC.authConfigGet,
    handle(async () => {
      const config = getFirebaseConfig();
      if (!config) {
        throw new AppError(
          "provider_not_configured",
          "Google sign-in has not been set up on this install. Add your Firebase configuration in Settings first.",
        );
      }
      // Safe to return: a Firebase web config identifies the project, it does
      // not grant access, and shipping it in a client is the intended usage.
      return config;
    }),
  );

  register(
    IPC.authConfigSet,
    handle(async (_db, payload: unknown) => {
      const config = parse(firebaseConfigSchema, payload);
      setFirebaseConfig(config);
      return authStatus();
    }),
  );

  register(
    IPC.authConfigClear,
    handle(async () => {
      clearFirebaseConfig();
      return authStatus();
    }),
  );

  register(
    IPC.authBegin,
    handle(async () => {
      const config = getFirebaseConfig();
      if (!config) {
        throw new AppError(
          "provider_not_configured",
          "Google sign-in has not been set up on this install. Add your Firebase configuration in Account settings first.",
        );
      }
      if (!config.clientId.trim()) {
        throw new AppError(
          "provider_not_configured",
          "The Google OAuth web client ID is missing from this install's Firebase configuration. Add it in Account → Account sign-in configuration, then try again.",
        );
      }
      return beginGoogleSignIn(config.clientId);
    }),
  );

  /**
   * The renderer reports that it exchanged the Google ID token for a Firebase
   * session. This is a renderer-supplied credential, so the token's signature
   * is verified against Google's published keys before any session is written.
   * A forged token can no longer mint a session and unlock the IPC channels.
   */
  register(
    IPC.authComplete,
    handle(async (_db, payload: unknown) => {
      const { idToken } = parse(googleIdTokenSchema, payload);
      const config = getFirebaseConfig();
      if (!config) {
        throw new AppError("provider_not_configured", "Google sign-in has not been set up on this install.");
      }
      // Verify signature, issuer, audience and expiry before trusting any claim.
      const claims = await verifyIdToken(idToken, { clientId: config.clientId, projectId: config.projectId });
      storeSession(buildSession(claims as unknown as Parameters<typeof buildSession>[0]));
      logger.info("google sign-in completed", { verified: claims.email_verified === true });
      // Record the session renewal. Best-effort: a logging failure cannot undo
      // a verified sign-in.
      void recordSignIn("session-refresh", typeof claims.email === "string" ? claims.email : null);
      return authStatus();
    }),
  );

  register(
    IPC.authSignOut,
    handle(async () => {
      signOut();
      return authStatus();
    }),
  );

  // --- Providers ---------------------------------------------------------
  register(
    IPC.providersStatus,
    handle((db) => providerStatusList(getSettings(db))),
  );

  register(
    IPC.credentialsSet,
    handle((db, payload: unknown) => {
      const { provider, apiKey } = parse(setCredentialSchema, payload);
      setCredential(provider as ProviderName, { apiKey });
      recordAudit(db, "credential.set", { meta: { provider } });
      return { ok: true as const };
    }),
  );

  register(
    IPC.credentialsClear,
    handle((db, payload: unknown) => {
      const { provider } = parse(z.object({ provider: z.enum(["ai", "search", "threatIntel", "mediaForensics", "exposure"]) }), payload);
      clearCredential(provider as ProviderName);
      recordAudit(db, "credential.cleared", { meta: { provider } });
      return { ok: true as const };
    }),
  );

  register(
    IPC.providersTest,
    handle(async (db, payload: unknown) => {
      const { provider } = parse(providerTestSchema, payload);
      const result = await testProvider(provider);
      db.prepare(
        `INSERT INTO provider_health (provider, checked_at, ok, message)
         VALUES (?, datetime('now'), ?, ?)
         ON CONFLICT(provider) DO UPDATE SET checked_at = datetime('now'),
                                              ok = excluded.ok,
                                              message = excluded.message`,
      ).run(provider, result.ok ? 1 : 0, result.message.slice(0, 300));
      return result;
    }),
  );

  // --- Files -------------------------------------------------------------
  register(
    IPC.fileSelect,
    handle(async (_db, payload: unknown) => {
      const { accept, maxBytes } = parse(
        z.object({
          accept: z.array(z.string()).max(20),
          // 0 means "no limit". The scan, shred and quarantine flows pass it,
          // so rejecting it here turned their pickers into dead buttons.
          maxBytes: z.number().int().min(0).max(50 * 1024 * 1024),
        }),
        payload,
      );

      // "dir" is the caller's marker for a folder picker (the scheduled scan
      // target). Without it the dialog can only return files, so the folder the
      // interface asks for could never be chosen.
      const wantsDirectory = accept.includes("dir");
      const result = await dialog.showOpenDialog({
        title: wantsDirectory ? "Choose a folder" : "Choose a file",
        properties: [wantsDirectory ? "openDirectory" : "openFile"],
        ...(wantsDirectory
          ? {}
          : { filters: [{ name: "Supported files", extensions: accept.map((a) => a.replace(".", "")) }] }),
      });
      if (result.canceled || !result.filePaths[0]) return { canceled: true };

      const path = result.filePaths[0];
      const info = await stat(path);
      // The OS dialog is the consent boundary. Record this path so the read and
      // destructive channels will accept it - and only it.
      grantDialogPath(path);
      // Return a size the UI can explain, but do not read the bytes yet: an
      // oversized file is rejected before anything is loaded into memory.
      if (maxBytes > 0 && info.size > maxBytes) {
        throw new AppError(
          "payload_too_large",
          `That file is ${(info.size / 1_048_576).toFixed(1)} MB. The limit is ${(maxBytes / 1_048_576).toFixed(1)} MB.`,
        );
      }
      return { canceled: false, path, name: basename(path), size: info.size };
    }),
  );

  register(
    IPC.fileReadText,
    handle(async (_db, payload: unknown) => {
      const { path } = parse(z.object({ path: z.string().min(1).max(4096) }), payload);
      const ALLOWED = new Set([".txt", ".md", ".csv", ".json", ".html", ".htm"]);

      // The path must be one the user chose through the OS dialog. Without this
      // check a hostile renderer could read any .json/.txt file on disk.
      consumeDialogGrant(path);
      if (!ALLOWED.has(extname(path).toLowerCase())) {
        throw new AppError("bad_request", "That file type is not supported. Choose a plain text document.");
      }
      const info = await stat(path);
      if (info.size > 5 * 1024 * 1024) {
        throw new AppError("payload_too_large", "That file is too large to read as text.");
      }

      const raw = await readFile(path, "utf8");
      const truncated = raw.length > 200_000;
      return { text: truncated ? raw.slice(0, 200_000) : raw, truncated };
    }),
  );

  // --- Activity ---------------------------------------------------------
  // The audit trail the application has been writing since it was built, read
  // back. Nothing new is collected to show it - this is a view over rows that
  // already existed, which is why there is no separate "enable logging" step.
  register(
    IPC.activityList,
    handle((db, payload: unknown) => {
      const { limit } = parse(listActivitySchema, payload);
      return recentAudit(db, limit);
    }),
  );

  // --- Media inspection -------------------------------------------------
  // The renderer cannot name a path: the OS dialog in this handler is the only
  // way to choose a file, exactly as for email and VPN configurations.
  register(
    IPC.mediaInspect,
    handle(async (db) => {
      const result = await dialog.showOpenDialog({
        title: "Choose an image or document to inspect",
        properties: ["openFile"],
        filters: [
          { name: "Images and documents", extensions: ["jpg", "jpeg", "png", "gif", "webp", "bmp", "tif", "tiff", "pdf", "svg", "ico", "heic", "heif", "avif"] },
          { name: "All files", extensions: ["*"] },
        ],
      });
      if (result.canceled || !result.filePaths[0]) return { canceled: true };

      const inspection = await inspectMedia(result.filePaths[0]);

      // Outcome only: the format, whether the name matched, and how many things
      // were found. Deliberately not the filename - the audit table is
      // unencrypted, and an image's name is frequently the sensitive part.
      recordAudit(db, "media.inspected", {
        type: "media",
        meta: {
          kind: inspection.actualKind,
          mismatch: inspection.typeMismatch,
          findings: inspection.findings.length,
        },
      });

      return { canceled: false, inspection };
    }),
  );

  // --- Authenticator (RFC 6238) ------------------------------------------
  // There is no channel that returns a stored secret, and `totpList` returns
  // labels only by construction rather than by filtering: `listAccounts()`
  // maps to a type that has no secret field.
  register(IPC.totpStatus, handle(async () => totpStoreStatus()));

  register(IPC.totpList, handle(async () => listTotpAccounts()));

  register(
    IPC.totpAdd,
    handle((db, payload: unknown) => {
      const request = parse(addTotpSchema, payload);
      const code = addTotpAccount(request);
      recordAudit(db, "totp.added", { type: "authenticator", id: code.id });
      return code;
    }),
  );

  register(
    IPC.totpCode,
    handle(async (_db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      return totpCodeFor(id);
    }),
  );

  register(
    IPC.totpRemove,
    handle((db, payload: unknown) => {
      const { id } = parse(idSchema, payload);
      removeTotpAccount(id);
      recordAudit(db, "totp.removed", { type: "authenticator", id });
      return { ok: true as const };
    }),
  );

  // Renames an account. The request carries no secret and the answer is the
  // same secret-free entry shape as the list.
  register(
    IPC.totpRename,
    handle((db, payload: unknown) => {
      const request = parse(renameTotpSchema, payload);
      const entry = renameTotpAccount(request);
      recordAudit(db, "totp.renamed", { type: "authenticator", id: entry.id });
      return entry;
    }),
  );

  // --- Network exposure --------------------------------------------------
  // Runs the platform's own enumerator and reports what it printed, including
  // "it printed nothing I could read" as an answer in its own right.
  register(IPC.networkExposure, handle(async () => checkExposure()));

  // --- Paid features -------------------------------------------------------
  // All are gated behind tierAllowsPaidFeatures(). The main process refuses
  // when paid features are off; the renderer can call freely and will receive
  // a paid_features_required error.

  register(
    IPC.leakedPasswordCheck,
    handle(async (_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Leaked password check is a paid feature.");
      }
      const { password } = parse(leakedPasswordCheckSchema, payload);
      return checkLeakedPassword(password);
    }),
  );

  register(
    IPC.photoScrub,
    handle(async (_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Photo metadata scrubber is a paid feature.");
      }
      const request = parse(photoScrubSchema, payload);
      return scrubPhoto(request);
    }),
  );

  register(
    IPC.passwordGenerate,
    handle(async (_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Password generator is a paid feature.");
      }
      const request = parse(passwordGenerateSchema, payload);
      return generatePassword(request);
    }),
  );

  register(
    IPC.qrSafetyCheck,
    handle(async (_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "QR code safety checker is a paid feature.");
      }
      const request = parse(qrSafetyCheckSchema, payload);
      return checkQrSafety(request);
    }),
  );

  register(
    IPC.vaultCreate,
    handle((_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Encrypted vault is a paid feature.");
      }
      const request = parse(vaultCreateSchema, payload);
      return createVaultEntryOp({
        title: request.title,
        type: request.type,
        content: request.content,
        fileName: request.fileName,
        fileSize: request.fileSize,
        fileData: request.fileData,
      });
    }),
  );

  register(
    IPC.vaultList,
    handle((_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Encrypted vault is a paid feature.");
      }
      parse(vaultListSchema, payload);
      return listVaultEntriesOp();
    }),
  );

  register(
    IPC.vaultRead,
    handle((_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Encrypted vault is a paid feature.");
      }
      const request = parse(vaultReadSchema, payload);
      return readVaultEntryOp(request.id);
    }),
  );

  register(
    IPC.vaultDelete,
    handle((_db, payload: unknown) => {
      if (!tierAllowsPaidFeatures()) {
        throw new AppError("paid_features_required", "Encrypted vault is a paid feature.");
      }
      const request = parse(vaultDeleteSchema, payload);
      return deleteVaultEntryOp(request.id);
    }),
  );

  // --- Logs --------------------------------------------------------------
  register(
    IPC.logsExport,
    handle(async () => {
      const result = await dialog.showSaveDialog({
        title: "Export application log",
        defaultPath: "nalorel.log",
        filters: [{ name: "Log", extensions: ["log"] }],
      });
      if (result.canceled || !result.filePath) return { ok: false };
      await writeFile(result.filePath, logger.read(), "utf8");
      return { ok: true, path: basename(result.filePath) };
    }),
  );
}

/** Cheap reachability probe. Never throws; a failure means "offline". */
async function isOnline(): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    await fetch("https://example.com", { method: "HEAD", signal: controller.signal });
    clearTimeout(timer);
    return true;
  } catch {
    return false;
  }
}

/**
 * A genuine round trip to the provider. It never reports success just because
 * a key was typed in.
 */
async function testProvider(provider: string): Promise<{ ok: boolean; message: string }> {
  const config =
    provider === "ai" ? resolveAi() : provider === "search" ? resolveSearch() : resolveThreatIntel();

  if (!config.apiKey) {
    return { ok: false, message: "No API key is configured for this provider yet." };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);

    // Each provider exposes a different endpoint; the cheapest authenticated
    // request that will fail loudly if the key is wrong.
    let url: string;
    let headers: Record<string, string>;
    let method = "GET";
    let body: string | undefined;
    if (provider === "search" && config.providerKind === "tavily") {
      // Tavily is POST-only, so the Brave-shaped probe would fail here even
      // with a perfectly good key. One basic search: a single credit, and the
      // same result ceiling the adapter itself would request.
      url = config.baseUrl;
      method = "POST";
      headers = {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${config.apiKey}`,
      };
      body = JSON.stringify({ query: "connectivity", max_results: 1, search_depth: "basic" });
    } else if (provider === "search") {
      url = `${config.baseUrl}?q=connectivity&count=1`;
      headers = { "X-Subscription-Token": config.apiKey, Accept: "application/json" };
    } else if (provider === "ai") {
      url = `${config.baseUrl.replace(/\/+$/, "")}/models`;
      headers = { Authorization: `Bearer ${config.apiKey}` };
    } else {
      url = `${config.baseUrl}/threatLists`;
      headers = { "x-goog-api-key": config.apiKey };
    }

    const response = await fetch(url, { method, headers, body, signal: controller.signal });
    clearTimeout(timer);

    if (response.ok) return { ok: true, message: "Connected successfully." };
    if (response.status === 401 || response.status === 403) {
      return { ok: false, message: "The provider rejected the API key." };
    }
    return { ok: false, message: `The provider responded with status ${response.status}.` };
  } catch (err) {
    return {
      ok: false,
      message: `Could not reach the provider: ${err instanceof Error ? err.message : "unknown error"}.`,
    };
  }
}

/**
 * Plain-text report rendering.
 *
 * Deliberately includes limitations and provider status. A report that only
 * listed the scary findings would misrepresent what was actually checked.
 */
function renderReportText(title: string, analysis: ReturnType<typeof toDetail>): string {
  const line = "=".repeat(72);
  const out: string[] = [title, line, ""];

  out.push(`Module:        ${analysis.module}`);
  out.push(`Assessed:      ${analysis.createdAt}`);
  out.push(`Assessment:    ${analysis.riskLabel ?? analysis.riskLevel ?? "unknown"}`);
  if (analysis.verdict) out.push(`Verdict:       ${analysis.verdict}`);
  out.push("");
  out.push("SUMMARY", line, analysis.summary, "");

  out.push("INPUT ANALYSED", line, analysis.input, "");

  if (analysis.findings.length) {
    out.push("FINDINGS", line);
    for (const f of analysis.findings) {
      out.push(`- [${f.severity.toUpperCase()}] ${f.title}`);
      out.push(`  ${f.explanation}`);
      if (f.evidence) out.push(`  Evidence: ${f.evidence}`);
      if (f.recommendedAction) out.push(`  Suggested: ${f.recommendedAction}`);
      out.push("");
    }
  }

  if (analysis.sources.length) {
    out.push("SOURCES", line);
    for (const s of analysis.sources) {
      out.push(`- ${s.title ?? s.url}`);
      out.push(`  ${s.url}`);
      if (s.publishedAt) out.push(`  Published: ${s.publishedAt}`);
      if (s.excerpt) out.push(`  ${s.excerpt}`);
      out.push(`  Stance: ${s.stance}`);
      out.push("");
    }
  }

  if (analysis.limitations.length) {
    out.push("LIMITATIONS", line);
    for (const l of analysis.limitations) out.push(`- ${l}`);
    out.push("");
  }

  if (analysis.recommendedActions.length) {
    out.push("RECOMMENDED ACTIONS", line);
    for (const a of analysis.recommendedActions) out.push(`- ${a}`);
    out.push("");
  }

  out.push("PROVIDERS USED", line);
  if (analysis.providers.length) {
    for (const p of analysis.providers) out.push(`- ${p.provider}: ${p.status} - ${p.detail}`);
  } else {
    out.push("- None. This assessment came from local checks only.");
  }
  out.push("");
  out.push(line);
  out.push(
    "Digital Guardian reports what its checks found. It cannot guarantee that a",
    "site is safe, that a claim is true, or that media is authentic. Verify",
    "important decisions using the sources listed above.",
  );

  return out.join("\n");
}
