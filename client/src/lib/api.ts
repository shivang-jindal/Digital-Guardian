/**
 * Typed access to the preload bridge.
 *
 * The main process answers with either a result or an error envelope. Typing it
 * as the result would mean every call site had to narrow it, and forgetting to
 * would render `undefined` as if it were data. So the envelope is unwrapped
 * here, once, and every caller gets either a real value or a thrown `ApiError`
 * carrying a message that is safe to show a user.
 */

import type {
  AnalysisDetailView,
  AnalysisSummaryView,
  AppStatus,
  AuthStatus,
  LocalAuthStatus,
  PasswordSummary,
  PasswordDetail,
  ChecklistItemView,
  NalorelApi,
  FirebaseConfig,
  LicensePlan,
  LicenseStatus,
  ListResult,
  ModerationCaseView,
  ProviderStatusInfo,
  ReportView,
  Settings,
  StatsView,
  SubmitAnalysisRequest,
  UpdateModerationCaseRequest,
  GeneratedPassword,
  LeakedPasswordCheckResult,
  PhotoScrubResult,
  QrSafetyCheckResult,
  VaultEntry,
  VaultReadResult,
  SignInLogConfig,
  SignInLogTestResult,
  SpywareAuditReport,
  BrowserSecurityReport,
  SecurityProductsReport,
  FileReputationResult,
  AntivirusOverview,
  FullScanStatus,
  ThreatHistory,
  SignatureUpdateResult,
  ProtectionEvent,
  ScheduleSettings,
  HardeningAudit,
  HardeningFinding,
  QuietModeState,
  ApplyHardeningResult,
  QuietModeResult,
  FirewallStatus,
  FirewallSetResult,
  TamperProtectionStatus,
  SystemIntegrityStatus,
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
  OurRiskAssessment,
  OurEngineStats,
  OurProtectionStatus,
} from "@nalorel/shared";

/** The bridge exposed on `window.dg` by the preload script. */
declare global {
  interface Window {
    dg?: NalorelApi;
  }
}

interface ErrorEnvelope {
  __error: true;
  code: string;
  message: string;
  details?: unknown;
}

function isEnvelope(value: unknown): value is ErrorEnvelope {
  return typeof value === "object" && value !== null && "__error" in value;
}

/** An error the UI is allowed to render verbatim. Never carries a stack. */
export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }

  /** Field-level messages, when the failure was a validation failure. */
  fieldErrors(): { field: string; message: string }[] {
    if (!Array.isArray(this.details)) return [];
    return this.details as { field: string; message: string }[];
  }
}

function bridge(): NalorelApi {
  const api = (window as unknown as { dg?: NalorelApi }).dg;
  if (!api) {
    throw new ApiError(
      "bridge_unavailable",
      "The application bridge is not available. Restart Digital Guardian - if it keeps happening, the install may be damaged.",
    );
  }
  return api;
}

/** Invoke and unwrap. Every renderer-to-main call goes through this. */
async function call<T>(fn: (api: NalorelApi) => Promise<T>): Promise<T> {
  let raw: unknown;
  try {
    raw = await fn(bridge());
  } catch (err) {
    // A transport-level failure: the main process died or the window is closing.
    throw new ApiError(
      "transport_error",
      err instanceof Error ? err.message : "The application did not respond.",
    );
  }
  if (isEnvelope(raw)) {
    throw new ApiError(raw.code, raw.message, raw.details);
  }
  return raw as T;
}

export const api = {
  getAppVersion: () => call((a) => a.getAppVersion()),
  getApplicationStatus: () => call((a) => a.getApplicationStatus()),
  openExternal: (url: string) => call((a) => a.openExternal(url)),

  submitAnalysis: (request: SubmitAnalysisRequest) =>
    call((a) => a.submitAnalysis(request)),
  getAnalysisHistory: (request: Parameters<NalorelApi["getAnalysisHistory"]>[0] = {}) =>
    call((a) => a.getAnalysisHistory(request)),
  getAnalysisReport: (id: string) => call((a) => a.getAnalysisReport(id)),
  deleteAnalysis: (id: string) => call((a) => a.deleteAnalysis(id)),
  getAnalysisStats: () => call((a) => a.getAnalysisStats()),

  saveReport: (request: { analysisId: string; title: string }) => call((a) => a.saveReport(request)),
  listReports: () => call((a) => a.listReports()),
  getReport: (id: string) => call((a) => a.getReport(id)),
  deleteReport: (id: string) => call((a) => a.deleteReport(id)),
  exportReportText: (id: string) => call((a) => a.exportReportText(id)),
  exportReportToFile: (id: string) => call((a) => a.exportReportToFile(id)),

  getSettings: () => call((a) => a.getSettings()),
  updateSettings: (patch: Partial<Settings>) => call((a) => a.updateSettings(patch)),
  clearHistory: () => call((a) => a.clearHistory()),
  exportAllData: () => call((a) => a.exportAllData()),
  createBackup: () => call((a) => a.createBackup()),
  restoreBackup: () => call((a) => a.restoreBackup()),

  getChecklist: () => call((a) => a.getChecklist()),
  updateChecklist: (request: { key: string; completed: boolean; note?: string | null }) =>
    call((a) => a.updateChecklist(request as Parameters<NalorelApi["updateChecklist"]>[0])),

  listModerationCases: () => call((a) => a.listModerationCases()),
  createModerationCase: (request: { analysisId: string; category?: string; note?: string | null }) =>
    call((a) => a.createModerationCase(request as Parameters<NalorelApi["createModerationCase"]>[0])),
  updateModerationCase: (request: UpdateModerationCaseRequest) => call((a) => a.updateModerationCase(request)),
  getModerationCase: (id: string) =>
    call((a) => a.getModerationCase(id) as Promise<ModerationCaseView & { notes: { body: string; createdAt: string }[] }>),

  getProviderStatus: () => call((a) => a.getProviderStatus()),
  setProviderCredential: (request: { provider: string; apiKey: string; baseUrl?: string; model?: string }) =>
    call((a) =>
      a.setProviderCredential(request as Parameters<NalorelApi["setProviderCredential"]>[0]),
    ),
  clearProviderCredential: (provider: string) => call((a) => a.clearProviderCredential(provider)),
  testProvider: (request: { provider: "ai" | "search" | "threatIntel" }) => call((a) => a.testProvider(request)),

  emailAnalyse: () => call((a) => a.emailAnalyse()),
  emailAnalyseText: (source: string) => call((a) => a.emailAnalyseText(source)),

  vpnProtocols: () => call((a) => a.vpnProtocols()),
  vpnValidateText: (source: string) => call((a) => a.vpnValidateText(source)),
  vpnValidateFile: () => call((a) => a.vpnValidateFile()),
  vpnListProfiles: () => call((a) => a.vpnListProfiles()),
  vpnAddProfile: (label: string, source: string) => call((a) => a.vpnAddProfile(label, source)),
  vpnRemoveProfile: (id: string) => call((a) => a.vpnRemoveProfile(id)),
  vpnTunnelStatus: () => call((a) => a.vpnTunnelStatus()),
  vpnWindowsAvailability: () => call((a) => a.vpnWindowsAvailability()),
  vpnWindowsList: () => call((a) => a.vpnWindowsList()),
  vpnWindowsCreate: (input: {
    name: string;
    serverAddress: string;
    tunnelType: string;
    username: string;
    password: string;
    splitTunnel: boolean;
  }) => call((a) => a.vpnWindowsCreate(input)),
  vpnWindowsConnect: (name: string) => call((a) => a.vpnWindowsConnect(name)),
  vpnWindowsDisconnect: (name: string) => call((a) => a.vpnWindowsDisconnect(name)),
  vpnWindowsRemove: (name: string) => call((a) => a.vpnWindowsRemove(name)),
  vpnProviders: () => call((a) => a.vpnProviders()),

  protectSelfTest: () => call((a) => a.protectSelfTest()),

  scanEngineStatus: () => call((a) => a.scanEngineStatus()),
  scanPaths: (paths: string[]) => call((a) => a.scanPaths(paths)),
  scanQuarantineList: () => call((a) => a.scanQuarantineList()),
  scanQuarantineAdd: (path: string) => call((a) => a.scanQuarantineAdd(path)),
  scanQuarantineRestore: (name: string) => call((a) => a.scanQuarantineRestore(name)),
  scanQuarantineDelete: (name: string) => call((a) => a.scanQuarantineDelete(name)),
  scanScheduleGet: () => call((a) => a.scanScheduleGet()),
  scanScheduleSet: (settings: { enabled?: boolean; intervalHours?: number; targetPath?: string | null }) =>
    call((a) => a.scanScheduleSet(settings)),
  scanShred: (path: string) => call((a) => a.scanShred(path)),

  protectScanPage: (url: string) => call((a) => a.protectScanPage(url)),
  protectInspectHtml: (html: string, pageUrl: string) => call((a) => a.protectInspectHtml(html, pageUrl)),
  protectSystemStatus: () => call((a) => a.protectSystemStatus()),
  protectSystemInstall: () => call((a) => a.protectSystemInstall()),
  protectSystemRemove: () => call((a) => a.protectSystemRemove()),

  getLicenseStatus: () => call((a) => a.getLicenseStatus()),
  redeemCoupon: (request: { code: string }) => call((a) => a.redeemCoupon(request)),

  getSignInLogConfig: () => call((a) => a.getSignInLogConfig()),
  setSignInLogConfig: (request: { url: string; enabled?: boolean }) =>
    call((a) => a.setSignInLogConfig({ url: request.url, enabled: request.enabled ?? true })),
  clearSignInLogConfig: () => call((a) => a.clearSignInLogConfig()),
  testSignInLog: () => call((a) => a.testSignInLog()),

  spywareAudit: () => call((a) => a.spywareAudit()),
  browserAudit: () => call((a) => a.browserAudit()),
  securityProducts: () => call((a) => a.securityProducts()),
  fileReputation: (path: string) => call((a) => a.fileReputation(path)),

  avOverview: () => call((a) => a.avOverview()),
  avFullScanStart: () => call((a) => a.avFullScanStart()),
  avFullScanStatus: () => call((a) => a.avFullScanStatus()),
  avThreatHistory: () => call((a) => a.avThreatHistory()),
  avUpdateSignatures: () => call((a) => a.avUpdateSignatures()),
  avProtectionEvents: () => call((a) => a.avProtectionEvents()),

  applyHardening: (request: { id: string }) => call((a) => a.applyHardening(request)),
  hardeningAudit: () => call((a) => a.hardeningAudit()),
  quietModeGet: () => call((a) => a.quietModeGet()),
  quietModeSet: (request: { enabled: boolean }) => call((a) => a.quietModeSet(request)),
  firewallStatus: () => call((a) => a.firewallStatus()),
  firewallSetProfile: (request: { name: "Domain" | "Public" | "Private"; enabled: boolean }) =>
    call((a) => a.firewallSetProfile(request)),
  tamperProtectionStatus: () => call((a) => a.tamperProtectionStatus()),
  systemIntegrityStatus: () => call((a) => a.systemIntegrityStatus()),

  // Digital Guardian's own AV / firewall engine - no external engine involved.
  ourAvStatus: () => call((a) => a.ourAvStatus()),
  ourAvPickFolder: () => call((a) => a.ourAvPickFolder()),
  ourAvScanCancel: () => call((a) => a.ourAvScanCancel()),
  ourAvScanStart: (request: { target: string }) => call((a) => a.ourAvScanStart(request)),
  ourAvScanStatus: () => call((a) => a.ourAvScanStatus()),
  ourAvSignatures: () => call((a) => a.ourAvSignatures()),
  ourAvAddSignature: (request: {
    sha256: string; name: string; severity: "malicious" | "suspicious"; description: string; source: string;
  }) => call((a) => a.ourAvAddSignature(request)),
  ourAvVerifySignatures: () => call((a) => a.ourAvVerifySignatures()),
  ourAvImportSignatures: () => call((a) => a.ourAvImportSignatures()),
  ourAvReport: () => call((a) => a.ourAvReport()),
  ourAvSuppressList: (): Promise<OurSuppression[]> => call((a) => a.ourAvSuppressList()),
  ourAvSuppressAdd: (request: { value: string; reason: string }) => call((a) => a.ourAvSuppressAdd(request)),
  ourAvSuppressRemove: (request: { id: string }) => call((a) => a.ourAvSuppressRemove(request)),
  ourAvQuarantineList: () => call((a) => a.ourAvQuarantineList()),
  ourAvQuarantineAdd: (request: { path: string; reason: string }) => call((a) => a.ourAvQuarantineAdd(request)),
  ourAvQuarantineRestore: (request: { id: string }) => call((a) => a.ourAvQuarantineRestore(request)),
  ourAvQuarantineDelete: (request: { id: string }) => call((a) => a.ourAvQuarantineDelete(request)),
  ourAvFirewallRules: () => call((a) => a.ourAvFirewallRules()),
  ourAvFirewallAdd: (request: {
    name: string; direction: "in" | "out"; action: "allow" | "block";
    protocol: "tcp" | "udp" | "any"; port: number | null; remoteAddress: string | null;
    program: string | null; enabled: boolean;
  }) => call((a) => a.ourAvFirewallAdd(request)),
  ourAvFirewallRemove: (request: { id: string }) => call((a) => a.ourAvFirewallRemove(request)),
  ourAvFirewallToggle: (request: { id: string; enabled: boolean }) => call((a) => a.ourAvFirewallToggle(request)),
  ourAvFirewallSync: () => call((a) => a.ourAvFirewallSync()),
  ourAvFirewallRevert: () => call((a) => a.ourAvFirewallRevert()),

  // Active shield & blocklist.
  ourAvShieldStart: (request: { paths: string[]; autoQuarantine: boolean }) => call((a) => a.ourAvShieldStart(request)),
  ourAvShieldStop: () => call((a) => a.ourAvShieldStop()),
  ourAvShieldStatus: () => call((a) => a.ourAvShieldStatus()),
  ourAvBlocklist: () => call((a) => a.ourAvBlocklist()),
  ourAvBlockAdd: (request: { value: string; type: "domain" | "ip"; reason: string; enabled: boolean }) =>
    call((a) => a.ourAvBlockAdd(request)),
  ourAvBlockRemove: (request: { id: string }) => call((a) => a.ourAvBlockRemove(request)),
  ourAvBlockToggle: (request: { id: string; enabled: boolean }) => call((a) => a.ourAvBlockToggle(request)),
  ourAvBlockApply: () => call((a) => a.ourAvBlockApply()),
  ourAvBlockRevert: () => call((a) => a.ourAvBlockRevert()),
  ourAvConnections: () => call((a) => a.ourAvConnections()),

  // Protection service.
  protectServiceStart: (request: { intervalSeconds: number; watchedFiles: string[] }) =>
    call((a) => a.protectServiceStart(request)),
  protectServiceStop: () => call((a) => a.protectServiceStop()),
  protectServiceStatus: () => call((a) => a.protectServiceStatus()),
  protectServiceCycle: () => call((a) => a.protectServiceCycle()),
  protectServiceEventsClear: () => call((a) => a.protectServiceEventsClear()),
  protectProcessTerminate: (request: { pid: number; confirmed: true }) => call((a) => a.protectProcessTerminate(request)),

  getAuthStatus: () => call((a) => a.getAuthStatus()),
  localAuthStatus: () => call((a) => a.localAuthStatus()),
  localAuthSetup: (request: { passphrase: string; hint: string }) => call((a) => a.localAuthSetup(request)),
  localAuthUnlock: (request: { passphrase: string }) => call((a) => a.localAuthUnlock(request)),
  localAuthClear: () => call((a) => a.localAuthClear()),
  passwordList: () => call((a) => a.passwordList()),
  passwordGet: (request: { id: string }) => call((a) => a.passwordGet(request)),
  passwordAdd: (request: { title: string; site: string; username: string; password: string; notes: string }) =>
    call((a) => a.passwordAdd(request)),
  passwordUpdate: (request: { id: string; title: string; site: string; username: string; password: string; notes: string }) =>
    call((a) => a.passwordUpdate(request)),
  passwordDelete: (request: { id: string }) => call((a) => a.passwordDelete(request)),
  passwordClearAll: () => call((a) => a.passwordClearAll()),
  passwordAudit: () => call((a) => a.passwordAudit()),
  getAuthConfig: () => call((a) => a.getAuthConfig()),
  setAuthConfig: (config: FirebaseConfig) => call((a) => a.setAuthConfig(config)),
  clearAuthConfig: () => call((a) => a.clearAuthConfig()),
  beginGoogleSignIn: () => call((a) => a.beginGoogleSignIn()),
  completeGoogleSignIn: (idToken: string) => call((a) => a.completeGoogleSignIn(idToken)),
  signOut: () => call((a) => a.signOut()),

  selectFile: (options: { accept: string[]; maxBytes: number }) => call((a) => a.selectFile(options)),
  readSelectedTextFile: (path: string) => call((a) => a.readSelectedTextFile(path)),

  exportLogs: () => call((a) => a.exportLogs()),

  listActivity: (request: { limit?: number } = {}) => call((a) => a.listActivity(request)),
  inspectMedia: () => call((a) => a.inspectMedia()),

  totpStatus: () => call((a) => a.totpStatus()),
  addTotpAccount: (request: {
    label: string;
    secret: string;
    issuer?: string;
    digits?: number;
    periodSeconds?: number;
  }) => call((a) => a.addTotpAccount(request)),
  listTotpAccounts: () => call((a) => a.listTotpAccounts()),
  getCurrentTotpCode: (id: string) => call((a) => a.getCurrentTotpCode(id)),
  removeTotpAccount: (id: string) => call((a) => a.removeTotpAccount(id)),
  renameTotpAccount: (request: { id: string; label: string; issuer?: string | null }) =>
    call((a) => a.renameTotpAccount(request)),

  checkNetworkExposure: () => call((a) => a.checkNetworkExposure()),

  // --- Paid features -------------------------------------------------------
  checkLeakedPassword: (request: { password: string }) =>
    call((a) => a.checkLeakedPassword(request)),
  scrubPhoto: (request: { stripGps?: boolean; stripSoftware?: boolean; stripTimestamps?: boolean }) =>
    call((a) => a.scrubPhoto(request)),
  generatePassword: (request: {
    length?: number;
    includeUpper?: boolean;
    includeLower?: boolean;
    includeDigits?: boolean;
    includeSymbols?: boolean;
    passphrase?: boolean;
    wordCount?: number;
    separator?: string;
  }) => call((a) => a.generatePassword(request)),
  checkQrSafety: (request: { content: string; checkPhishing?: boolean; checkMalware?: boolean }) =>
    call((a) => a.checkQrSafety(request)),
  createVaultEntry: (request: {
    title: string;
    type: "note" | "file";
    content?: string;
    fileName?: string;
    fileSize?: number;
    fileData?: string;
  }) => call((a) => a.createVaultEntry(request)),
  listVaultEntries: (request: { limit?: number } = {}) =>
    call((a) => a.listVaultEntries(request)),
  readVaultEntry: (request: { id: string }) =>
    call((a) => a.readVaultEntry(request)),
  deleteVaultEntry: (request: { id: string }) =>
    call((a) => a.deleteVaultEntry(request)),
};

export type Api = typeof api;
export type {
  AnalysisDetailView,
  AnalysisSummaryView,
  AppStatus,
  AuthStatus,
  LocalAuthStatus,
  PasswordSummary,
  PasswordDetail,
  ChecklistItemView,
  FirebaseConfig,
  GeneratedPassword,
  LeakedPasswordCheckResult,
  LicensePlan,
  LicenseStatus,
  ListResult,
  ModerationCaseView,
  PhotoScrubResult,
  ProviderStatusInfo,
  QrSafetyCheckResult,
  ReportView,
  SignInLogConfig,
  SignInLogTestResult,
  SpywareAuditReport,
  BrowserSecurityReport,
  SecurityProductsReport,
  FileReputationResult,
  AntivirusOverview,
  FullScanStatus,
  ThreatHistory,
  SignatureUpdateResult,
  ProtectionEvent,
  ScheduleSettings,
  HardeningAudit,
  HardeningFinding,
  QuietModeState,
  ApplyHardeningResult,
  QuietModeResult,
  FirewallStatus,
  FirewallSetResult,
  TamperProtectionStatus,
  SystemIntegrityStatus,
  OurSignatureDatabase,
  OurSecurityReport,
  OurScanState,
  OurQuarantineEntry,
  OurFirewallRule,
  OurFirewallSyncResult,
  OurShieldStatus,
  OurBlockEntry,
  OurBlockApplyResult,
  OurConnectionMatch,
  OurRiskAssessment,
  OurEngineStats,
  OurProtectionStatus,
  Settings,
  StatsView,
  VaultEntry,
  VaultReadResult,
};
