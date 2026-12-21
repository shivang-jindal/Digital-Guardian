/**
 * Browser-only mock of the preload bridge.
 *
 * WHY THIS EXISTS
 *
 * The interface is a React app that normally talks to the Electron main process
 * through `window.dg`. Opening it in a plain browser - for UI work, for a quick
 * look at a layout change, for a screenshot - gives you no bridge at all and an
 * error on every screen, which makes the UI needlessly painful to work on.
 *
 * This supplies plausible-shaped data so the interface can be reviewed in a
 * browser. It is gated on `import.meta.env.DEV`, so it is compiled out of
 * production builds entirely: if `window.dg` is missing in a packaged app, the
 * user gets the honest "bridge unavailable" error rather than invented data.
 *
 * It is NOT a stub in the analysis sense. Nothing here ever claims a real
 * security result was produced.
 */

import type { LicenseStatus, NalorelApi, Settings, SystemFilterStatus } from "@nalorel/shared";

/**
 * Preview sign-in state, kept in sessionStorage so a refresh keeps the gate.
 * Dev-only: this whole module is compiled out of production builds.
 */
const PREVIEW_SESSION_KEY = "dg-preview-signed-in";
function previewSignedIn(): boolean {
  try {
    return sessionStorage.getItem(PREVIEW_SESSION_KEY) === "1";
  } catch {
    return false;
  }
}
function setPreviewSignedIn(value: boolean): void {
  try {
    sessionStorage.setItem(PREVIEW_SESSION_KEY, value ? "1" : "0");
  } catch {
    // Storage blocked - the gate fails closed (stays signed out).
  }
}

/**
 * Digital Guardian is free and unrestricted, so there is no countdown and nothing to
 * activate. Stated plainly here rather than faking a trial.
 */
/**
 * The browser preview cannot reach a real antivirus engine. It reports that
 * honestly rather than faking a scan result, which would be the single most
 * dangerous thing this mock could do.
 */
const PREVIEW_ENGINE_STATUS = {
  kind: "unavailable" as const,
  name: "Microsoft Defender",
  available: false,
  reason:
    "The browser preview cannot query your antivirus. Run the desktop app to see what is protecting this machine.",
  realTimeProtection: null,
  signatureAgeDays: null,
  realTimeScanningAvailable: false as const,
  realTimeScanningReason:
    "Real-time scanning needs a kernel filesystem driver and a signed security product. Digital Guardian cannot provide that, " +
    "and will not show a switch that does nothing. Use your operating system's built-in protection, which is already " +
    "running.",
};

const PREVIEW_SCHEDULE = {
  enabled: false,
  intervalHours: 24,
  targetPath: null,
  nextRunAt: null,
  lastRunAt: null,
  lastResult: null,
  mode: "target" as const,
};

/**
 * Preview data for the Email page.
 *
 * Shaped like a real spoofed PayPal message so the interface can be reviewed
 * with something meaningful on screen. Clearly labelled as a preview, because a
 * phishing example rendered without that label could be mistaken for a real
 * result.
 */
const PREVIEW_EMAIL = {
  headers: {
    from: '"PayPal Security Team" <noreply@paypa1-support.ru>',
    fromAddress: "noreply@paypa1-support.ru",
    subject: "Urgent: your account will be suspended within 24 hours",
    date: "Mon, 6 Oct 2026 09:14:20 +0100",
    to: "recipient@example.com",
    replyTo: "collector.secure@mailbox-collector.top",
    returnPath: "<someone@gmail.com>",
  },
  authentication: [
    {
      mechanism: "spf" as const,
      verdict: "fail" as const,
      raw: "spf=fail (google.com: domain of does not designate 209.85.220.41)",
      meaning:
        "The sending server is NOT authorised to send for this domain. This message was not sent through the real organisation's mail servers.",
    },
    {
      mechanism: "dmarc" as const,
      verdict: "fail" as const,
      raw: "dmarc=fail header.from=paypa1-support.ru",
      meaning:
        "The message FAILED the domain's own DMARC policy. The receiving server considers this sender unauthorised.",
    },
  ],
  authenticationFailed: true,
  originatingIp: "209.85.220.41",
  body: { text: "Dear valued customer, verify your account immediately.", html: null },
  attachments: [],
  signals: [
    {
      id: "email.brand_impersonation",
      category: "phishing" as const,
      severity: "high" as const,
      isSignal: true,
      title: "Pretends to be paypal",
      explanation:
        "The sender's display name and subject mention paypal, but the message actually came from paypa1-support.ru.",
      evidence: "noreply@paypa1-support.ru",
      recommendedAction: "Do not use any link in this message.",
    },
    {
      id: "email.reply_to_mismatch",
      category: "phishing" as const,
      severity: "high" as const,
      isSignal: true,
      title: "Replies go somewhere else",
      explanation:
        "The message appears to come from one address, but replying would send your response to a completely different one.",
      evidence: "From: noreply@paypa1-support.ru / Reply-To: collector.secure@mailbox-collector.top",
      recommendedAction: "Do not reply.",
    },
  ],
  assessment: "high_risk" as const,
  summary:
    "This message has 2 strong indicators of being an attack. This is browser preview data, not a real analysis.",
  limitations: ["Preview data. Run the desktop app to analyse a real message."],
  recommendedActions: [
    "Do not click any link in this message.",
    "Do not open any attachment.",
  ],
};

const PREVIEW_EMAIL_PREVIEW = (source: string) => ({
  ...PREVIEW_EMAIL,
  headers: { ...PREVIEW_EMAIL.headers, subject: source.slice(0, 60) },
  summary: "Browser preview only. No real analysis was performed.",
});

/**
 * Protocol metadata for the preview.
 *
 * Mirrors the real table, including PPTP being refused. A preview that showed
 * PPTP as supported would misrepresent what the app does.
 */
const PREVIEW_VPN_PROTOCOLS = [
  {
    name: "WireGuard",
    tagline: "Modern and fast",
    detail:
      "Uses modern cryptography, has fewer lines of code than OpenVPN, and reconnects in under a second.",
    configHint: "wg-quick .conf file from your provider",
    supported: true,
  },
  {
    name: "OpenVPN",
    tagline: "Widest compatibility",
    detail: "The longest-established protocol, supported by essentially every provider and platform.",
    configHint: ".ovpn file from your provider",
    supported: true,
  },
  {
    name: "Outline",
    tagline: "Simple access key",
    detail: "Built by Google Jigsaw. You get a single access key rather than a configuration file.",
    configHint: "access key starting with ss://",
    supported: true,
  },
  {
    name: "PPTP",
    tagline: "Legacy, not offered",
    detail: "Old, slow, and no longer secure. Current operating systems have removed it.",
    configHint: "not applicable",
    supported: false,
  },
];

const PREVIEW_VPN_PARSE = (source: string) => ({
  ok: source.includes("PrivateKey"),
  summary: source.includes("PrivateKey") ? "WireGuard, 1 route" : null,
  server: "vpn.example.com:51820",
  protocol: source.includes("PrivateKey") ? ("wireguard" as const) : null,
  issues: source.includes("PrivateKey")
    ? []
    : [
        {
          severity: "error" as const,
          message: "No PrivateKey in the [Interface] section.",
          remedy: "Re-download the configuration from your provider.",
        },
      ],
  blocked: null,
});

const LICENSE_STATUS_PREVIEW: LicenseStatus = {
  tier: "supporter",
  plan: null,
  expiresAt: null,
  daysRemaining: null,
  active: true,
  reason: null,
  billingConfigured: false,
  verificationReachable: false,
  source: "coupon",
  couponCode: "shivang",
  simulation: true,
};

/**
 * The browser preview cannot read or write the system hosts file. Saying so is
 * the whole point - a preview that reported a working system filter would be
 * claiming something it has not done.
 */
const PREVIEW_SYSTEM_FILTER: SystemFilterStatus = {
  installed: false,
  canInstall: false,
  blockedReason: "The browser preview cannot read or change the system hosts file.",
  hostnameCount: 51,
  unrepresentableRules: 0,
  hostsPath: "(not available in the browser preview)",
};

const now = Date.now();
const iso = (offsetDays = 0) => new Date(now - offsetDays * 86_400_000).toISOString();

const SAMPLE_ANALYSES = [
  {
    id: "11111111-1111-4111-8111-111111111111",
    module: "detect" as const,
    inputType: "url" as const,
    status: "completed" as const,
    riskLevel: "high" as const,
    riskLabel: "High concern",
    summary:
      "The domain closely resembles a well-known bank's login page and is not registered to that bank. Two structural indicators and one threat-intelligence hit were found.",
    inputPreview: "https://secure-login.paypa1-verify.example/account",
    createdAt: iso(0),
    completedAt: iso(0),
    findingCount: 3,
    sourceCount: 0,
    reportId: null,
  },
  {
    id: "22222222-2222-4222-8222-222222222222",
    module: "verify" as const,
    inputType: "claim_text" as const,
    status: "completed" as const,
    riskLevel: "inconclusive" as const,
    riskLabel: "Inconclusive",
    summary:
      "No search provider is configured, so no external evidence could be retrieved. No citation has been invented in its place.",
    inputPreview: "Drinking eight glasses of water a day is necessary for everyone.",
    createdAt: iso(1),
    completedAt: iso(1),
    findingCount: 1,
    sourceCount: 0,
    reportId: null,
  },
  {
    id: "33333333-3333-4333-8333-333333333333",
    module: "protect" as const,
    inputType: "privacy_policy_text" as const,
    status: "completed" as const,
    riskLevel: "caution" as const,
    riskLabel: "Needs caution",
    summary:
      "The policy describes broad data sharing with advertising partners and does not state a specific retention period for inactive accounts.",
    inputPreview: "We collect your name, email address and browsing activity in order to…",
    createdAt: iso(3),
    completedAt: iso(3),
    findingCount: 4,
    sourceCount: 0,
    reportId: null,
  },
  {
    id: "44444444-4444-4444-8444-444444444444",
    module: "moderate" as const,
    inputType: "moderation_text" as const,
    status: "completed" as const,
    // `caution`, not `medium`. `medium` is a *finding severity*; the risk scale
    // is informational | low | caution | high | inconclusive. Under the invalid
    // value the badge fell back to the inconclusive chip - dashed border and a
    // "?" glyph - while still reading "Needs caution", so the glyph and the
    // label contradicted each other in the one place colour is not allowed to
    // carry meaning alone.
    riskLevel: "caution" as const,
    riskLabel: "Needs caution",
    summary:
      "Repeated second-person insults and one coercive request were detected. A human should read the surrounding context before drawing a conclusion.",
    inputPreview: "you are worthless and nobody wants you here",
    createdAt: iso(5),
    completedAt: iso(5),
    findingCount: 2,
    sourceCount: 0,
    reportId: null,
  },
];

function sampleDetail(id: string) {
  const summary = SAMPLE_ANALYSES.find((a) => a.id === id) ?? SAMPLE_ANALYSES[0]!;
  return {
    ...summary,
    input: summary.inputPreview,
    context: null,
    verdict: null,
    confidence: {
      level: "moderate" as const,
      caveat: "Based on pattern matching against the local rule set. This is not a calibrated probability.",
    },
    findings: [
      {
        id: "url.brand_lookalike",
        category: "impersonation",
        severity: "high" as const,
        isSignal: true,
        title: "Lookalike domain",
        explanation:
          "The registrable domain is not a well-known brand but is written to read as one. A single substituted or added character is a common way to intercept credentials.",
        evidence: "paypa1-verify.example — paypa1 substitutes 'l' for '1'",
        recommendedAction: "Do not enter any credentials. Navigate to the site from a bookmark you already had.",
        confidence: "strong" as const,
      },
      {
        id: "url.no_https_org",
        category: "transport",
        severity: "low" as const,
        isSignal: false,
        title: "Unusual subdomain depth",
        explanation: "Four subdomain levels is more than this kind of service typically needs.",
        evidence: null,
        recommendedAction: null,
        confidence: "weak" as const,
      },
    ],
    sources: [],
    providers: [
      { provider: "rules", status: "ok" as const, detail: "Structural analysis completed locally.", latencyMs: 12 },
      { provider: "threat_intel", status: "not_configured" as const, detail: "No threat-intelligence provider configured.", latencyMs: null },
    ],
    limitations: [
      "No threat-intelligence provider is configured, so this domain has not been checked against known-malicious lists.",
      "The page itself was not retrieved, so its content was not examined.",
    ],
    recommendedActions: [
      "Do not enter credentials or payment details.",
      "If you already entered details, change that password from the real site and enable two-factor authentication.",
    ],
    structured: null,
    expiresAt: iso(90),
    usedExternalData: false,
  };
}

export function createMockBridge(): NalorelApi {
  return {
    getAppVersion: async () => ({ version: "0.1.0-preview" }),
    getApplicationStatus: async () => ({
      version: "0.1.0-preview",
      electronVersion: "—",
      chromeVersion: "—",
      nodeVersion: "—",
      platform: "browser",
      arch: "dev",
      databasePath: "— (in-memory preview)",
      databaseHealthy: true,
      online: true,
      theme: "light" as const,
      retentionDays: 90,
      analysisCount: SAMPLE_ANALYSES.length,
      checklistCompleted: 4,
      checklistTotal: 10,
      openModerationCases: 1,
      lastBackupAt: null,
    }),
    openExternal: async () => ({ ok: false }),

    submitAnalysis: async () => {
      throw {
        __error: true,
        code: "preview_only",
        message:
          "This is a browser preview. Analyses do not run here — open the desktop app to run a real check.",
      };
    },
    getAnalysisHistory: async () => ({
      items: SAMPLE_ANALYSES,
      total: SAMPLE_ANALYSES.length,
      page: 1,
      pageSize: 25,
    }),
    getAnalysisReport: async (id: string) => sampleDetail(id),
    deleteAnalysis: async () => ({ ok: true as const }),
    getAnalysisStats: async () => ({
      byModule: { detect: 1, verify: 1, protect: 1, moderate: 1 },
      byRisk: { high: 1, inconclusive: 1, caution: 1 },
      totalAnalyses: SAMPLE_ANALYSES.length,
      totalReports: 0,
      last30Days: SAMPLE_ANALYSES.length,
      providerCallsLast30Days: 0,
    }),

    saveReport: async () => ({
      id: "55555555-5555-4555-8555-555555555555",
      analysisId: SAMPLE_ANALYSES[0]!.id,
      title: "Preview report",
      module: "detect" as const,
      createdAt: iso(0),
      expiresAt: iso(90),
      status: "active",
    }),
    listReports: async () => [],
    getReport: async (id: string) => ({
      report: {
        id: "55555555-5555-4555-8555-555555555555",
        analysisId: id,
        title: "Preview report",
        module: "detect" as const,
        createdAt: iso(0),
        expiresAt: iso(90),
        status: "active",
      },
      analysis: sampleDetail(id),
    }),
    deleteReport: async () => ({ ok: true as const }),
    exportReportText: async () => ({ filename: "preview.txt", text: "Preview export." }),
    exportReportToFile: async () => ({ ok: false }),

    getSettings: async () => ({
      theme: "light" as const,
      retentionDays: 90,
      allowExternalAiByDefault: false,
      localAiEnabled: false,
      performPageFetch: false,
      telemetryEnabled: false,
      currency: "USD" as const,
    }),
    updateSettings: async (patch: Partial<Settings>) => ({
      theme: "light" as const,
      retentionDays: 90,
      allowExternalAiByDefault: false,
      localAiEnabled: false,
      performPageFetch: false,
      telemetryEnabled: false,
      currency: "USD" as const,
      ...patch,
    }),
    clearHistory: async () => ({ deleted: 0 }),
    exportAllData: async () => ({ path: null, count: 0 }),
    createBackup: async () => ({ canceled: true as const }),
    restoreBackup: async () => ({ canceled: true as const }),

    emailAnalyse: async () => PREVIEW_EMAIL,
    emailAnalyseText: async (source: string) => PREVIEW_EMAIL_PREVIEW(source),

    vpnProviders: async () => ({
      providers: [
        {
          id: "example-provider",
          name: "Example VPN",
          note: "Preview data only.",
          protocols: ["openvpn", "wireguard", "ikev2"] as const,
          credentialsPage: "Sign in to your own account and look for the manual setup section.",
          docsUrl: "https://example.com/setup",
          perDeviceKeys: false,
          ikev2NeedsCertificate: true,
        },
      ],
      protocols: [
        {
          protocol: "ikev2" as const,
          name: "IKEv2",
          defaultPort: 500,
          windowsNative: true,
          requires: "Your provider's manual username and password.",
          tradeOff: "Built into Windows, reconnects quickly. Preview data.",
          canConfigureHere: false,
        },
      ],
    }),

    vpnProtocols: async () => PREVIEW_VPN_PROTOCOLS,
    vpnValidateText: async (source: string) => PREVIEW_VPN_PARSE(source),
    vpnValidateFile: async () => ({
      ok: false,
      summary: null,
      server: null,
      protocol: null,
      issues: [],
      blocked: null,
    }),
    vpnListProfiles: async () => [],
    vpnAddProfile: async () => ({ ok: false, message: "Not available in the browser preview." }),
    vpnRemoveProfile: async () => ({ ok: false, message: "Not available in the browser preview." }),
    vpnWindowsAvailability: async () => ({
      available: false,
      cmdlets: [],
      servicesRunning: [],
      reason: "The browser preview cannot query Windows VPN. Run the desktop app.",
      supportedTypes: [] as ("IKEv2" | "SSTP" | "L2TP")[],
      pptpReason: "PPTP is not offered.",
    }),
    vpnWindowsList: async () => [],
    vpnWindowsCreate: async () => ({ ok: false, message: "Not available in the browser preview." }),
    vpnWindowsConnect: async () => ({ ok: false, message: "Not available in the browser preview." }),
    vpnWindowsDisconnect: async () => ({ ok: false, message: "Not available in the browser preview." }),
    vpnWindowsRemove: async () => ({ ok: false, message: "Not available in the browser preview." }),

    vpnTunnelStatus: async () => ({
      connected: false,
      interfaces: [],
      routingThroughTunnel: false,
      method: "browser preview",
      note: "The browser preview cannot read this computer's network state. Run the desktop app.",
      checkedAt: Date.now(),
    }),

    scanEngineStatus: async () => PREVIEW_ENGINE_STATUS,
    scanPaths: async () => ({
      verdict: "unavailable" as const,
      engine: "unavailable" as const,
      scanned: 0,
      threats: [],
      durationMs: 0,
      message: "The browser preview cannot run a scan. Use the desktop app.",
      quarantined: [],
    }),
    scanQuarantineList: async () => [],
    scanQuarantineAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    scanQuarantineRestore: async () => ({ ok: false, message: "Not available in the browser preview." }),
    scanQuarantineDelete: async () => ({ ok: false, message: "Not available in the browser preview." }),
    scanScheduleGet: async () => PREVIEW_SCHEDULE,
    scanScheduleSet: async () => PREVIEW_SCHEDULE,
    scanShred: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
      reliable: false,
    }),
    protectSelfTest: async () => ({
      verdict: "inconclusive" as const,
      installed: false,
      leaked: [],
      blocked: [],
      explanation: "The browser preview cannot resolve DNS, so it cannot test the filter.",
      remedy: null,
      dohSuspected: false,
      checkedAt: Date.now(),
    }),

    protectScanPage: async (url: string) => ({
      report: {
        pageUrl: url,
        pageHost: "example.com",
        blockedCount: 2,
        trackerCount: 3,
        trackersPresent: true,
        thirdParties: ["www.googletagmanager.com", "connect.facebook.net", "cdn.example.com"],
        limitations: [
          "Ads and trackers are removed, but the space they occupied is not hidden. Pages may look incomplete.",
        ],
        requests: [
          {
            url: "https://www.googletagmanager.com/gtm.js",
            host: "www.googletagmanager.com",
            kind: "script" as const,
            blocked: true,
            category: "analytics" as const,
            reason: "Tag manager",
            thirdParty: true,
          },
          {
            url: "https://connect.facebook.net/en_US/fbevents.js",
            host: "connect.facebook.net",
            kind: "script" as const,
            blocked: true,
            category: "social" as const,
            reason: "Facebook tracking pixel",
            thirdParty: true,
          },
          {
            url: "https://cdn.example.com/logo.svg",
            host: "cdn.example.com",
            kind: "image" as const,
            blocked: false,
            category: null,
            reason: "Content CDN - never blocked",
            thirdParty: true,
          },
        ],
      },
      html: "<html><body><!-- nalorel: blocked Tag manager --></body></html>",
      text: "This is preview data. Run the desktop app to scan a real page.",
    }),
    protectInspectHtml: async (html: string, pageUrl: string) => ({
      report: {
        pageUrl,
        pageHost: "",
        blockedCount: 0,
        trackerCount: 0,
        trackersPresent: false,
        thirdParties: [],
        limitations: [
          "Ads and trackers are removed, but the space they occupied is not hidden. Pages may look incomplete.",
        ],
        requests: [],
      },
      html,
      text: html.replace(/<[^>]+>/g, " ").trim(),
    }),
    protectSystemStatus: async () => PREVIEW_SYSTEM_FILTER,
    protectSystemInstall: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
      status: PREVIEW_SYSTEM_FILTER,
    }),
    protectSystemRemove: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
      status: PREVIEW_SYSTEM_FILTER,
    }),

    getLicenseStatus: async () => LICENSE_STATUS_PREVIEW,
    getSignInLogConfig: async () => ({ configured: false, enabled: false, host: null, suffix: null }),
    setSignInLogConfig: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    clearSignInLogConfig: async () => ({ configured: false, enabled: false, host: null, suffix: null }),
    testSignInLog: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
    }),
    spywareAudit: async () => ({
      checkedAt: new Date().toISOString(),
      platform: "browser" as const,
      startupEntries: [],
      extensions: [],
      findings: [],
      partial: true,
      limitations: ["The browser preview cannot inspect the operating system. Run the desktop app."],
    }),
    browserAudit: async () => ({
      checkedAt: new Date().toISOString(),
      browsers: [],
      limitations: ["The browser preview cannot read browser profiles. Run the desktop app."],
    }),
    securityProducts: async () => ({
      products: [],
      available: false,
      note: "The browser preview cannot query the operating system's security centre.",
    }),
    fileReputation: async () => ({
      hash: "",
      configured: false,
      found: false,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      detectedBy: [],
      message: "Not available in the browser preview.",
    }),
    applyHardening: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
      applied: false,
    }),
    hardeningAudit: async () => ({
      checkedAt: new Date().toISOString(),
      platform: "browser",
      findings: [],
      openCount: 0,
      limitations: ["The browser preview cannot inspect the OS. Run the desktop app."],
    }),
    quietModeGet: async () => ({
      enabled: false,
      since: null,
    }),
    quietModeSet: async (request) => ({
      enabled: request.enabled,
      message: request.enabled
        ? "Quiet mode enabled (preview)."
        : "Quiet mode disabled (preview).",
    }),
    firewallStatus: async () => ({
      available: false,
      profiles: [],
      note: "The browser preview cannot query the OS firewall.",
      manageHint: "Use your operating system's firewall settings.",
    }),
    firewallSetProfile: async () => ({
      ok: false,
      applied: false,
      message: "Not available in the browser preview.",
    }),
    tamperProtectionStatus: async () => ({
      available: false,
      enabled: null,
      note: "The browser preview cannot query Defender Tamper Protection.",
      manageHint: "Use Windows Security.",
    }),
    systemIntegrityStatus: async () => ({
      platform: "browser",
      checkedAt: new Date().toISOString(),
      checks: [],
      note: "The browser preview cannot inspect the OS.",
    }),
    // Our own engine in the browser preview: signatures/heuristics are pure and
    // do run, but file-system and OS operations are disabled.
    ourAvStatus: async () => ({
      state: "idle" as const, target: null, startedAt: null, finishedAt: null,
      scanned: 0, detections: [], message: "File scanning is unavailable in the browser preview.",
      signatureVersion: 1, signatureCount: 1, risk: null, canceled: false,
      engineStats: { cachedFiles: 0, hits: 0, misses: 0, concurrency: 8, rulesVersion: 3, canceled: false },
    }),
    ourAvPickFolder: async () => ({ canceled: true, path: null }),
    ourAvScanStart: async () => ({ started: false, message: "File scanning is unavailable in the browser preview." }),
    ourAvScanCancel: async () => ({ ok: false, message: "File scanning is unavailable in the browser preview." }),
    ourAvScanStatus: async () => ({
      state: "idle" as const, target: null, startedAt: null, finishedAt: null,
      scanned: 0, detections: [], message: "File scanning is unavailable in the browser preview.",
      signatureVersion: 1, signatureCount: 1, risk: null, canceled: false,
      engineStats: { cachedFiles: 0, hits: 0, misses: 0, concurrency: 8, rulesVersion: 3, canceled: false },
    }),
    ourAvSignatures: async () => ({
      version: 1,
      digest: "seed-preview",
      updatedAt: new Date().toISOString(),
      signatures: [{
        sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        name: "EICAR-Test-File", severity: "malicious" as const,
        description: "Standard antivirus test string.", source: "Digital Guardian seed",
        addedAt: "2026-01-01T00:00:00.000Z",
      }],
    }),
    ourAvImportSignatures: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvReport: async () => ({
      generatedAt: new Date().toISOString(),
      summary: "No report data in the browser preview.",
      items: [],
      limitations: ["The browser preview cannot read the local engine."],
    }),
    ourAvVerifySignatures: async () => ({
      ok: false, errors: ["Signature validation is unavailable in the browser preview."], count: 0, digest: "",
    }),
    ourAvSuppressList: async () => [],
    ourAvSuppressAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvSuppressRemove: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvAddSignature: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvQuarantineList: async () => [],
    ourAvQuarantineAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvQuarantineRestore: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvQuarantineDelete: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvFirewallRules: async () => [],
    ourAvFirewallAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvFirewallRemove: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvFirewallToggle: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvFirewallSync: async () => ({
      ok: false, platform: "browser", results: [], note: "Not available in the browser preview.",
    }),
    ourAvFirewallRevert: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvShieldStart: async () => ({ started: false, message: "Not available in the browser preview." }),
    ourAvShieldStop: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvShieldStatus: async () => ({
      running: false, watchedPaths: [], autoQuarantine: true, events: [],
      note: "The browser preview cannot watch files.",
    }),
    ourAvBlocklist: async () => [],
    ourAvBlockAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvBlockRemove: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvBlockToggle: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvBlockApply: async () => ({
      ok: false, platform: "browser", domainsApplied: 0, ipsApplied: 0,
      message: "Not available in the browser preview.", note: "",
    }),
    ourAvBlockRevert: async () => ({ ok: false, message: "Not available in the browser preview." }),
    ourAvConnections: async () => ({ available: false, checked: 0, matches: [], note: "Not available in the browser preview." }),
    protectServiceStart: async () => ({ started: false, message: "Not available in the browser preview." }),
    protectServiceStop: async () => ({ ok: false, message: "Not available in the browser preview." }),
    protectServiceStatus: async () => ({
      running: false, intervalSeconds: 60, lastRunAt: null, nextRunAt: null,
      processesChecked: 0, connectionsChecked: 0, events: [],
      note: "The browser preview cannot monitor the OS.",
    }),
    protectServiceCycle: async () => ({ ok: false, message: "Not available in the browser preview." }),
    protectServiceEventsClear: async () => ({ ok: false, message: "Not available in the browser preview." }),
    protectProcessTerminate: async () => ({ ok: false, message: "Not available in the browser preview." }),
    avOverview: async () => ({
      engine: "unavailable" as const,
      engineName: "Browser preview",
      available: false,
      reason: "The browser preview cannot query the operating system's antivirus.",
      realTimeProtection: null,
      signatureAgeDays: null,
      productCount: 0,
      recentThreats: [],
      protectionEvents: [],
      checkedAt: new Date().toISOString(),
      note: "This app is not an antivirus engine. It drives the real engine on this machine.",
    }),
    avFullScanStart: async () => ({
      started: false,
      message: "Not available in the browser preview.",
      engine: "unavailable",
    }),
    avFullScanStatus: async () => ({
      state: "idle" as const,
      startedAt: null,
      finishedAt: null,
      message: "No full system scan has been run.",
      threatsFound: 0,
      engine: "unavailable" as const,
    }),
    avThreatHistory: async () => ({
      available: false,
      note: "Not available in the browser preview.",
      records: [],
    }),
    avUpdateSignatures: async () => ({
      ok: false,
      message: "Not available in the browser preview.",
      engine: "unavailable" as const,
    }),
    avProtectionEvents: async () => [],
    redeemCoupon: async (request) => ({
      ok: request.code.trim().toLowerCase() === "shivang",
      message:
        request.code.trim().toLowerCase() === "shivang"
          ? "Shivang — full access activated (preview)."
          : "That code was not recognised.",
      status: LICENSE_STATUS_PREVIEW,
    }),

    getChecklist: async () => {
      // Rows typed as tuples. An untyped array literal would widen every column
      // to `string | boolean | undefined`, because the array holds four strings
      // and a boolean; that is what the old `completed as boolean` cast was
      // papering over. Naming the columns removes the cast instead of hiding it.
      const rows: [string, string, string, string, boolean][] = [
        ["unique_passwords", "Use a different password for every account", "Reuse turns one leaked site into every account you own.", "accounts", true],
        ["password_manager", "Use a password manager", "Strong unique passwords are only practical if something remembers them.", "accounts", true],
        ["mfa", "Turn on multi-factor authentication", "Prefer an authenticator app or hardware key over SMS.", "accounts", true],
        ["recovery_options", "Check your account recovery options", "Make sure recovery contacts are ones you still control.", "accounts", false],
        ["software_updates", "Keep your operating system and apps updated", "Most exploited vulnerabilities already have a fix.", "device", true],
        ["device_lock", "Lock your screen automatically", "A short timeout protects an unattended machine.", "device", false],
        ["suspicious_login_awareness", "Know how to review recent account activity", "Find the login-history page now, while nothing is wrong.", "awareness", false],
        ["phishing_awareness", "Treat unexpected login requests as suspicious", "Open the service yourself, not from the message.", "awareness", false],
        ["privacy_settings", "Review privacy and tracking settings", "Defaults usually favour collection, not privacy.", "privacy", false],
        ["recovery_planning", "Plan how you would recover a lost account", "Know which email and phone each account depends on.", "accounts", false],
      ];
      return rows.map(([key, title, detail, category, completed]) => ({
        key,
        title,
        detail,
        category,
        completed,
        note: null,
        updatedAt: null,
      }));
    },
    updateChecklist: async () => [],

    listModerationCases: async () => [
      {
        id: "66666666-6666-4666-8666-666666666666",
        analysisId: SAMPLE_ANALYSES[3]!.id,
        category: "harassment",
        status: "claimed",
        severity: "medium",
        preview: "you are worthless and nobody wants you here",
        resolutionSummary: null,
        createdAt: iso(5),
        updatedAt: iso(4),
      },
    ],
    createModerationCase: async () => {
      throw {
        __error: true,
        code: "preview_only",
        message: "This is a browser preview. Nothing is saved here.",
      };
    },
    updateModerationCase: async () => {
      throw {
        __error: true,
        code: "preview_only",
        message: "This is a browser preview. Nothing is saved here.",
      };
    },
    getModerationCase: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },

    getProviderStatus: async () => [
      {
        provider: "search",
        label: "Web search (evidence)",
        configured: false,
        credentialPresent: false,
        lastCheckedAt: null,
        lastCheckOk: null,
        lastCheckMessage: null,
        capability: "Lets Verify retrieve real sources.",
      },
    ],
    setProviderCredential: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    clearProviderCredential: async () => ({ ok: true as const }),
    testProvider: async () => ({ ok: false, message: "Not available in the browser preview." }),

    localAuthStatus: async () => ({
      available: true, configured: false, hint: null, lockedUntil: null,
      attemptsRemaining: 5, note: "Preview: offline unlock is not available in the browser.",
    }),
    localAuthSetup: async () => ({ ok: false, message: "Not available in the browser preview." }),
    localAuthUnlock: async () => ({ ok: false, message: "Not available in the browser preview." }),
    localAuthClear: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordList: async () => ({
      available: true, entries: [],
      note: "Preview: the password store is not available in the browser.",
    }),
    passwordGet: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordAdd: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordUpdate: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordDelete: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordClearAll: async () => ({ ok: false, message: "Not available in the browser preview." }),
    passwordAudit: async () => ({
      available: true,
      checked: 0,
      weak: [],
      reused: [],
      note: "Preview: the password store is not available in the browser.",
    }),
    getAuthStatus: async () => ({
      configured: true,
      // The preview honours the same gate as the real app: signed out until a
      // (mock) sign-in is performed. Dev-only - compiled out of production.
      signedIn: previewSignedIn(),
      displayName: previewSignedIn() ? "Preview User" : null,
      email: previewSignedIn() ? "preview@example.test" : null,
      photoUrl: null,
      emailVerified: false,
      expiresAt: null,
      callbackRegistered: true,
      unavailableReason: null,
    }),
    getAuthConfig: async () => ({
      apiKey: "AIzaSyPreviewOnlyNotARealKey000000000000",
      authDomain: "preview.firebaseapp.com",
      projectId: "preview",
      appId: "1:000000000000:web:preview",
      clientId: "preview.apps.googleusercontent.com",
    }),
    setAuthConfig: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    clearAuthConfig: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    beginGoogleSignIn: async () => {
      // In preview there is no real browser round trip. Completing the mock
      // sign-in here lets the normal `waitForSession` poll observe the session
      // and unlock the gate, exactly as the real deep link would.
      setPreviewSignedIn(true);
      return { url: "about:blank#preview-signin" };
    },
    completeGoogleSignIn: async () => {
      setPreviewSignedIn(true);
      return {
        configured: true,
        signedIn: true,
        displayName: "Preview User",
        email: "preview@example.test",
        photoUrl: null,
        emailVerified: true,
        expiresAt: Date.now() + 3_600_000,
        callbackRegistered: true,
        unavailableReason: null,
      };
    },
    signOut: async () => {
      setPreviewSignedIn(false);
      return {
        configured: true,
        signedIn: false,
        displayName: null,
        email: null,
        photoUrl: null,
        emailVerified: false,
        expiresAt: null,
        callbackRegistered: true,
        unavailableReason: null,
      };
    },

    selectFile: async () => ({ canceled: true }),
    readSelectedTextFile: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    exportLogs: async () => ({ ok: false }),

    // --- Added October 2026 ------------------------------------------------
    listActivity: async () => [
      { id: "00000000-0000-0000-0000-000000000001", event: "analysis.created", entityType: "analysis", entityId: null, createdAt: iso(-1) },
      { id: "00000000-0000-0000-0000-000000000002", event: "settings.updated", entityType: "settings", entityId: null, createdAt: iso(-2) },
    ],
    inspectMedia: async () => ({ canceled: true }),
    totpStatus: async () => ({
      available: false,
      reason: "The browser preview has no operating-system keychain, so nothing can be saved here. Run the desktop application.",
      count: 0,
    }),
    addTotpAccount: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    listTotpAccounts: async () => [],
    getCurrentTotpCode: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    removeTotpAccount: async () => ({ ok: true as const }),
    renameTotpAccount: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    checkNetworkExposure: async () => ({
      platform: "browser",
      available: false,
      reason: "The browser preview has no access to this machine's listening sockets.",
      checkedAt: iso(0),
      listeners: [],
      counts: { total: 0, external: 0, loopback: 0, unknownProcess: 0 },
      summary: "Not available in the browser preview.",
      limitations: ["Run the desktop application to enumerate this machine's open ports."],
    }),
    // --- Paid features (preview stubs) -------------------------------------
    checkLeakedPassword: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    scrubPhoto: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    generatePassword: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    checkQrSafety: async (request) => ({
      content: request?.content ?? "",
      isUrl: false,
      verdict: "safe" as const,
      reasons: ["Preview only - no real check was performed."],
      domains: [],
      checkedAt: iso(0),
      limitations: ["Run the desktop application to perform a real QR safety check."],
    }),
    createVaultEntry: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    listVaultEntries: async () => ({ entries: [] }),
    readVaultEntry: async () => {
      throw { __error: true, code: "preview_only", message: "This is a browser preview." };
    },
    deleteVaultEntry: async () => ({ ok: true as const }),
  };
}

/**
 * Install the mock only when running in a browser during development.
 *
 * The `import.meta.env.DEV` guard is the whole safety mechanism: Vite replaces it
 * with `false` in a production build, so this module's side effect disappears
 * from the shipped bundle.
 */
export function installMockBridgeIfNeeded(): void {
  if (!import.meta.env.DEV) return;
  if ((window as unknown as { dg?: unknown }).dg) return;
  (window as unknown as { dg: unknown }).dg = createMockBridge();
}
