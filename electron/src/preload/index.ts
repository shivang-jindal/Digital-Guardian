/**
 * The preload bridge.
 *
 * This is the ONLY channel between the renderer and the main process, and its
 * whole design goal is to be small and boring. The renderer gets a fixed list
 * of named functions. It does not get `ipcRenderer`, it does not get a generic
 * `invoke(channel, ...)` escape hatch, and it cannot name a channel that was
 * not listed here.
 *
 * Adding a capability means adding a method here AND a validated handler in
 * ipc.ts. There is no way for the page to reach anything else.
 */

import { contextBridge, ipcRenderer } from "electron";
import { IPC } from "@nalorel/shared";
import type { NalorelApi } from "@nalorel/shared";

/**
 * Arguments cross a trust boundary, so they are structured-cloned plain data.
 * `wrap` therefore only forwards what it was given - it never re-derives the
 * channel from renderer input.
 */
function invoke<T>(channel: string, payload?: unknown): Promise<T> {
  return ipcRenderer.invoke(channel, payload) as Promise<T>;
}

const api: NalorelApi = {
  getAppVersion: () => invoke(IPC.appVersion),
  getApplicationStatus: () => invoke(IPC.appStatus),
  openExternal: (url) => invoke(IPC.openExternal, { url }),

  submitAnalysis: (request) => invoke(IPC.analysisSubmit, request),
  getAnalysisHistory: (request) => invoke(IPC.analysisList, request),
  getAnalysisReport: (id) => invoke(IPC.analysisGet, { id }),
  deleteAnalysis: (id) => invoke(IPC.analysisDelete, { id }),
  getAnalysisStats: () => invoke(IPC.analysisStats),

  saveReport: (request) => invoke(IPC.reportSave, request),
  listReports: () => invoke(IPC.reportList),
  getReport: (id) => invoke(IPC.reportGet, { id }),
  deleteReport: (id) => invoke(IPC.reportDelete, { id }),
  exportReportText: (id) => invoke(IPC.reportExportText, { id }),
  exportReportToFile: (id) => invoke(IPC.reportSaveAs, { id }),

  getSettings: () => invoke(IPC.settingsGet),
  updateSettings: (patch) => invoke(IPC.settingsUpdate, patch),
  clearHistory: () => invoke(IPC.dataClearHistory),
  exportAllData: () => invoke(IPC.dataExportAll),
  createBackup: () => invoke(IPC.dataBackupCreate),
  restoreBackup: () => invoke(IPC.dataBackupRestore),

  getChecklist: () => invoke(IPC.checklistGet),
  updateChecklist: (request) => invoke(IPC.checklistUpdate, request),

  listModerationCases: () => invoke(IPC.moderationListCases),
  createModerationCase: (request) => invoke(IPC.moderationCreateCase, request),
  updateModerationCase: (request) => invoke(IPC.moderationUpdateCase, request),
  getModerationCase: (id) => invoke(IPC.moderationGetCase, { id }),

  getProviderStatus: () => invoke(IPC.providersStatus),
  setProviderCredential: (request) => invoke(IPC.credentialsSet, request),
  clearProviderCredential: (provider) => invoke(IPC.credentialsClear, { provider }),
  testProvider: (request) => invoke(IPC.providersTest, request),

  emailAnalyse: () => invoke(IPC.emailAnalyse),
  emailAnalyseText: (source) => invoke(IPC.emailAnalyseText, { source }),

  vpnProtocols: () => invoke(IPC.vpnProtocols),
  vpnValidateText: (source) => invoke(IPC.vpnValidateText, { source }),
  vpnValidateFile: () => invoke(IPC.vpnValidateFile),
  vpnListProfiles: () => invoke(IPC.vpnListProfiles),
  vpnAddProfile: (label, source) => invoke(IPC.vpnAddProfile, { label, source }),
  vpnRemoveProfile: (id) => invoke(IPC.vpnRemoveProfile, { id }),
  vpnTunnelStatus: () => invoke(IPC.vpnTunnelStatus),
  vpnWindowsAvailability: () => invoke(IPC.vpnWindowsAvailability),
  vpnWindowsList: () => invoke(IPC.vpnWindowsList),
  vpnWindowsCreate: (input) => invoke(IPC.vpnWindowsCreate, input),
  vpnWindowsConnect: (name) => invoke(IPC.vpnWindowsConnect, { name }),
  vpnWindowsDisconnect: (name) => invoke(IPC.vpnWindowsDisconnect, { name }),
  vpnWindowsRemove: (name) => invoke(IPC.vpnWindowsRemove, { name }),
  vpnProviders: () => invoke(IPC.vpnProviders),

  protectSelfTest: () => invoke(IPC.protectSelfTest),

  scanEngineStatus: () => invoke(IPC.scanEngineStatus),
  scanPaths: (paths) => invoke(IPC.scanPaths, { paths }),
  scanQuarantineList: () => invoke(IPC.scanQuarantineList),
  scanQuarantineAdd: (path) => invoke(IPC.scanQuarantineAdd, { path }),
  scanQuarantineRestore: (name) => invoke(IPC.scanQuarantineRestore, { name }),
  scanQuarantineDelete: (name) => invoke(IPC.scanQuarantineDelete, { name }),
  scanScheduleGet: () => invoke(IPC.scanScheduleGet),
  scanScheduleSet: (settings) => invoke(IPC.scanScheduleSet, settings),
  scanShred: (path) => invoke(IPC.scanShred, { path }),

  protectScanPage: (url) => invoke(IPC.protectScanPage, { url }),
  protectInspectHtml: (html, pageUrl) => invoke(IPC.protectInspectHtml, { html, pageUrl }),
  protectSystemStatus: () => invoke(IPC.protectSystemStatus),
  protectSystemInstall: () => invoke(IPC.protectSystemInstall),
  protectSystemRemove: () => invoke(IPC.protectSystemRemove),

  getLicenseStatus: () => invoke(IPC.licenseStatus),
  redeemCoupon: (request) => invoke(IPC.redeemCoupon, request),
  getSignInLogConfig: () => invoke(IPC.signInLogGetConfig),
  setSignInLogConfig: (request) => invoke(IPC.signInLogSetConfig, request),
  clearSignInLogConfig: () => invoke(IPC.signInLogClearConfig),
  testSignInLog: () => invoke(IPC.signInLogTest),
  spywareAudit: () => invoke(IPC.securitySpywareAudit),
  browserAudit: () => invoke(IPC.securityBrowserAudit),
  securityProducts: () => invoke(IPC.securityProducts),
  fileReputation: (path) => invoke(IPC.securityFileReputation, { path }),
  avOverview: () => invoke(IPC.avOverview),
  avFullScanStart: () => invoke(IPC.avFullScanStart),
  avFullScanStatus: () => invoke(IPC.avFullScanStatus),
  avThreatHistory: () => invoke(IPC.avThreatHistory),
  avUpdateSignatures: () => invoke(IPC.avUpdateSignatures),
  avProtectionEvents: () => invoke(IPC.avProtectionEvents),
  applyHardening: (request) => invoke(IPC.securityHardeningApply, request),
  hardeningAudit: () => invoke(IPC.securityHardeningAudit),
  quietModeGet: () => invoke(IPC.quietModeGet),
  quietModeSet: (request) => invoke(IPC.quietModeSet, request),
  firewallStatus: () => invoke(IPC.firewallStatus),
  firewallSetProfile: (request) => invoke(IPC.firewallSetProfile, request),
  tamperProtectionStatus: () => invoke(IPC.tamperProtectionStatus),
  systemIntegrityStatus: () => invoke(IPC.systemIntegrityStatus),
  ourAvStatus: () => invoke(IPC.ourAvStatus),
  ourAvPickFolder: () => invoke(IPC.ourAvPickFolder),
  ourAvScanCancel: () => invoke(IPC.ourAvScanCancel),
  ourAvScanStart: (request) => invoke(IPC.ourAvScanStart, request),
  ourAvScanStatus: () => invoke(IPC.ourAvScanStatus),
  ourAvSignatures: () => invoke(IPC.ourAvSignatures),
  ourAvAddSignature: (request) => invoke(IPC.ourAvAddSignature, request),
  ourAvVerifySignatures: () => invoke(IPC.ourAvVerifySignatures),
  ourAvImportSignatures: () => invoke(IPC.ourAvImportSignatures),
  ourAvReport: () => invoke(IPC.ourAvReport),
  ourAvSuppressList: () => invoke(IPC.ourAvSuppressList),
  ourAvSuppressAdd: (request) => invoke(IPC.ourAvSuppressAdd, request),
  ourAvSuppressRemove: (request) => invoke(IPC.ourAvSuppressRemove, request),
  ourAvQuarantineList: () => invoke(IPC.ourAvQuarantineList),
  ourAvQuarantineAdd: (request) => invoke(IPC.ourAvQuarantineAdd, request),
  ourAvQuarantineRestore: (request) => invoke(IPC.ourAvQuarantineRestore, request),
  ourAvQuarantineDelete: (request) => invoke(IPC.ourAvQuarantineDelete, request),
  ourAvFirewallRules: () => invoke(IPC.ourAvFirewallRules),
  ourAvFirewallAdd: (request) => invoke(IPC.ourAvFirewallAdd, request),
  ourAvFirewallRemove: (request) => invoke(IPC.ourAvFirewallRemove, request),
  ourAvFirewallToggle: (request) => invoke(IPC.ourAvFirewallToggle, request),
  ourAvFirewallSync: () => invoke(IPC.ourAvFirewallSync),
  ourAvFirewallRevert: () => invoke(IPC.ourAvFirewallRevert),
  ourAvShieldStart: (request) => invoke(IPC.ourAvShieldStart, request),
  ourAvShieldStop: () => invoke(IPC.ourAvShieldStop),
  ourAvShieldStatus: () => invoke(IPC.ourAvShieldStatus),
  ourAvBlocklist: () => invoke(IPC.ourAvBlocklist),
  ourAvBlockAdd: (request) => invoke(IPC.ourAvBlockAdd, request),
  ourAvBlockRemove: (request) => invoke(IPC.ourAvBlockRemove, request),
  ourAvBlockToggle: (request) => invoke(IPC.ourAvBlockToggle, request),
  ourAvBlockApply: () => invoke(IPC.ourAvBlockApply),
  ourAvBlockRevert: () => invoke(IPC.ourAvBlockRevert),
  ourAvConnections: () => invoke(IPC.ourAvConnections),
  protectServiceStart: (request) => invoke(IPC.protectServiceStart, request),
  protectServiceStop: () => invoke(IPC.protectServiceStop),
  protectServiceStatus: () => invoke(IPC.protectServiceStatus),
  protectServiceCycle: () => invoke(IPC.protectServiceCycle),
  protectServiceEventsClear: () => invoke(IPC.protectServiceEventsClear),
  protectProcessTerminate: (request) => invoke(IPC.protectProcessTerminate, request),

  getAuthStatus: () => invoke(IPC.authStatus),
  localAuthStatus: () => invoke(IPC.localAuthStatus),
  localAuthSetup: (request) => invoke(IPC.localAuthSetup, request),
  localAuthUnlock: (request) => invoke(IPC.localAuthUnlock, request),
  localAuthClear: () => invoke(IPC.localAuthClear),
  passwordList: () => invoke(IPC.passwordList),
  passwordGet: (request) => invoke(IPC.passwordGet, request),
  passwordAdd: (request) => invoke(IPC.passwordAdd, request),
  passwordUpdate: (request) => invoke(IPC.passwordUpdate, request),
  passwordDelete: (request) => invoke(IPC.passwordDelete, request),
  passwordClearAll: () => invoke(IPC.passwordClearAll),
  passwordAudit: () => invoke(IPC.passwordAudit),
  getAuthConfig: () => invoke(IPC.authConfigGet),
  setAuthConfig: (config) => invoke(IPC.authConfigSet, config),
  clearAuthConfig: () => invoke(IPC.authConfigClear),
  beginGoogleSignIn: () => invoke(IPC.authBegin),
  completeGoogleSignIn: (idToken) => invoke(IPC.authComplete, { idToken }),
  signOut: () => invoke(IPC.authSignOut),

  selectFile: (options) => invoke(IPC.fileSelect, options),
  readSelectedTextFile: (path) => invoke(IPC.fileReadText, { path }),

  exportLogs: () => invoke(IPC.logsExport),

  listActivity: (request) => invoke(IPC.activityList, request ?? {}),
  inspectMedia: () => invoke(IPC.mediaInspect),

  totpStatus: () => invoke(IPC.totpStatus),
  addTotpAccount: (request) => invoke(IPC.totpAdd, request),
  listTotpAccounts: () => invoke(IPC.totpList),
  getCurrentTotpCode: (id) => invoke(IPC.totpCode, { id }),
  removeTotpAccount: (id) => invoke(IPC.totpRemove, { id }),
  renameTotpAccount: (request) => invoke(IPC.totpRename, request),

  checkNetworkExposure: () => invoke(IPC.networkExposure),

  // --- Paid features -------------------------------------------------------
  checkLeakedPassword: (request) => invoke(IPC.leakedPasswordCheck, request),
  scrubPhoto: (request) => invoke(IPC.photoScrub, request),
  generatePassword: (request) => invoke(IPC.passwordGenerate, request),
  checkQrSafety: (request) => invoke(IPC.qrSafetyCheck, request),
  createVaultEntry: (request) => invoke(IPC.vaultCreate, request),
  listVaultEntries: (request) => invoke(IPC.vaultList, request),
  readVaultEntry: (request) => invoke(IPC.vaultRead, request),
  deleteVaultEntry: (request) => invoke(IPC.vaultDelete, request),
};

contextBridge.exposeInMainWorld("dg", api);
