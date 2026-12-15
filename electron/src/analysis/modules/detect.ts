/**
 * DETECT - suspicious links, scam messages and manipulated media.
 *
 * Three input shapes share one risk vocabulary:
 *
 *   url          -> structural analysis + optional reputation + optional fetch
 *   message_text -> scam indicator rules, each with the phrase that triggered it
 *   media        -> provenance/metadata checks, and an honest "no provider"
 *                   state when no forensics service is configured
 *
 * The two-way honesty rule:
 *   - a structurally odd URL is never called malicious on pattern alone;
 *   - a URL absent from a threat list is never called safe.
 * Both produce findings and a risk level with the contributing evidence shown.
 */

import {
  analyzeUrlStructure,
  type AnalysisContext,
  type AnalysisDeps,
  type FindingDraft,
  type ModuleAdapter,
  type ModuleAnalysisResult,
  type ProviderOutcome,
  parseUrl,
  type StructuralSignal,
} from "@nalorel/shared";
import { assessConfidence, classifyRisk, CONFIDENCE_CAVEAT } from "@nalorel/shared";

/** Signals that are strong enough on their own to be treated as high severity. */
const STANDALONE_HIGH = new Set(["url.brand_lookalike", "url.mixed_script", "url.userinfo"]);

function signalToFinding(signal: StructuralSignal, source: string): FindingDraft {
  return {
    id: signal.id,
    category: "url_structure",
    severity: signal.severity,
    isSignal: signal.isSignal,
    title: signal.title,
    explanation: signal.explanation,
    evidence: `Observed in: ${source}`,
    recommendedAction: signal.recommendedAction,
  };
}

export const detectAdapter: ModuleAdapter = {
  module: "detect",

  async run(ctx: AnalysisContext, deps: AnalysisDeps): Promise<ModuleAnalysisResult> {
    switch (ctx.inputType) {
      case "url":
        return analyzeUrl(ctx, deps);
      case "message_text":
        return analyzeMessage(ctx);
      case "media":
      case "message_image":
        return analyzeMedia(ctx, deps);
      default:
        return {
          summary: "That input type is not handled by the detection module.",
          risk: classifyRisk([]),
          confidence: { level: "weak", caveat: CONFIDENCE_CAVEAT },
          findings: [],
          sources: [],
          providers: [],
          limitations: ["Unsupported input type for this module."],
          recommendedActions: [],
          structured: {},
        };
    }
  },
};

// --- URL ---------------------------------------------------------------------

async function analyzeUrl(ctx: AnalysisContext, deps: AnalysisDeps): Promise<ModuleAnalysisResult> {
  const parsed = parseUrl(ctx.input);
  if (!parsed.ok || !parsed.url) {
    return {
      summary: "That input is not a URL this checker can analyse.",
      risk: classifyRisk([]),
      confidence: { level: "weak", caveat: CONFIDENCE_CAVEAT },
      findings: [],
      sources: [],
      providers: [],
      limitations: [parsed.error ?? "Unparseable URL."],
      recommendedActions: ["Copy the full link, including the part after https://, and try again."],
      structured: {},
    };
  }

  const url = parsed.url;
  const providers: ProviderOutcome[] = [];
  const findings: FindingDraft[] = [];
  const limitations: string[] = [];
  const recommendedActions: string[] = [];

  // --- Passive structural analysis (always runs) ---
  const structure = analyzeUrlStructure(ctx.input);
  if (structure) {
    for (const signal of structure.signals) {
      findings.push(signalToFinding(signal, url.toString()));
    }
  }

  // --- Reputation lookup (optional) ---
  let reputation: "malicious" | "suspicious" | "clean" | "unknown" = "unknown";
  let reputationSource: string | null = null;

  if (!deps.threatIntel) {
    providers.push({
      provider: "threat_intel",
      status: "not_configured",
      detail:
        "No threat-intelligence provider is configured, so this URL was not checked against any blocklist. The checks that ran were structural only.",
    });
    limitations.push(
      "This URL was NOT checked against a threat database. The checks that ran examine the link's structure only, which cannot detect a site that is new or simply unknown.",
    );
  } else {
    const started = Date.now();
    try {
      const result = await deps.threatIntel.lookup(url.toString());
      reputation = result.verdict;
      reputationSource = result.source;
      providers.push({
        provider: "threat_intel",
        status: "ok",
        detail:
          result.verdict === "clean"
            ? "This URL is not present on the configured threat list. That is not the same as it being safe."
            : `This URL matched: ${result.categories.join(", ") || "an unspecified threat category"}.`,
        latencyMs: Date.now() - started,
      });

      if (result.verdict === "malicious" || result.verdict === "suspicious") {
        findings.push({
          id: "reputation.match",
          category: "reputation",
          severity: result.verdict === "malicious" ? "critical" : "high",
          isSignal: true,
          title: `Threat intelligence lists this URL as ${result.verdict}`,
          explanation: `${result.categories.join(", ") || "A threat category was reported"} by ${reputationSource}. This is a positive match against a third-party list.`,
          evidence: url.toString(),
          recommendedAction: "Do not open this link. If you already entered credentials, change the password immediately.",
        });
      }
    } catch (err) {
      providers.push({
        provider: "threat_intel",
        status: "unavailable",
        detail: "The threat-intelligence service could not be reached, so no reputation check was completed.",
        latencyMs: Date.now() - started,
      });
      limitations.push("The threat-intelligence lookup did not complete, so no reputation data is included.");
      deps.logger.warn("threat intel lookup failed", {
        reason: err instanceof Error ? err.message : "unknown",
      });
    }
  }

  // --- Optional fetch, to observe redirects and final destination ---
  let finalUrl: string | null = null;
  if (!deps.secureFetch) {
    providers.push({
      provider: "fetch",
      status: "not_configured",
      detail: "Link fetching is disabled, so redirects and the final destination were not inspected.",
    });
  } else {
    const started = Date.now();
    const fetched = await deps.secureFetch(url.toString(), { timeoutMs: 6000, maxBytes: 512 * 1024 });
    providers.push({
      provider: "fetch",
      status: fetched.ok ? "ok" : "unavailable",
      detail: fetched.ok
        ? `Fetched the page (${fetched.status}); ${fetched.redirects.length} redirect${fetched.redirects.length === 1 ? "" : "s"} followed.`
        : fetched.reason ?? "The link could not be fetched.",
      latencyMs: Date.now() - started,
    });

    if (fetched.ok) {
      finalUrl = fetched.finalUrl;
      if (fetched.redirects.length > 0) {
        findings.push({
          id: "fetch.redirects",
          category: "redirects",
          severity: fetched.redirects.length >= 3 ? "medium" : "low",
          isSignal: true,
          title: `The link redirects ${fetched.redirects.length} time${fetched.redirects.length === 1 ? "" : "s"} before reaching its destination`,
          explanation: `Redirect chain: ${fetched.redirects.join(" → ")}`,
          evidence: finalUrl ?? url.toString(),
          recommendedAction:
            "Check where the chain ends, not where it starts. If the final destination is not what you expected, close the page.",
        });
      }
    } else if (fetched.reason) {
      limitations.push(`The link could not be inspected: ${fetched.reason}`);
    }
  }

  // --- Risk ---
  const risk = classifyRisk(findings);

  // Contextual advice, never as a signal.
  if (risk.level === "high" || risk.level === "caution") {
    recommendedActions.push(
      "Do not enter passwords, payment details or personal information on this site.",
      "If you did not expect this link, close it and navigate to the service directly.",
    );
  }
  if (risk.level === "low" || risk.level === "informational") {
    recommendedActions.push(
      "Nothing alarming was found by the checks that ran, but this is not a guarantee that the site is safe.",
    );
  }

  limitations.push(
    "Structural checks examine the link itself. They cannot detect a fraudulent site that uses an ordinary-looking domain.",
    "A URL that is absent from threat lists is not evidence of safety; the lists cover only known-bad destinations.",
  );

  const confidence = assessConfidence({
    sourceCount: providers.filter((p) => p.status === "ok").length,
    failedProviderCount: providers.filter((p) => p.status === "unavailable" || p.status === "error").length,
    assessable: findings.length > 0,
  });

  return {
    summary: buildSummary(url.toString(), risk.level, findings, reputation),
    risk,
    confidence: { level: confidence.level, caveat: CONFIDENCE_CAVEAT },
    findings,
    sources: [],
    providers,
    limitations,
    recommendedActions,
    structured: {
      registrableDomain: structure?.domain ?? null,
      isIpHost: structure?.isIpHost ?? false,
      isShortener: structure?.isShortener ?? false,
      punycode: structure?.punycode ?? false,
      subdomainDepth: structure?.subdomainDepth ?? 0,
      reputation,
      reputationSource,
      finalUrl,
      signalCount: findings.length,
      standaloneHighSignals: findings.filter((f) => f.id && STANDALONE_HIGH.has(f.id)).map((f) => f.id),
    },
  };
}

function buildSummary(
  url: string,
  level: string,
  findings: FindingDraft[],
  reputation: string,
): string {
  const host = new URL(url).hostname;
  const signals = findings.filter((f) => f.isSignal).length;
  if (level === "inconclusive") {
    return `No risk signals were found in the structure of ${host}, but no active checks were performed, so this is inconclusive rather than a clean result.`;
  }
  const rep = reputation === "unknown" ? "" : " A threat-intelligence lookup was also performed.";
  return `${signals} structural indicator${signals === 1 ? "" : "s"} were found in ${host}, giving a "${level}" assessment.${rep}`;
}

// --- Scam message ------------------------------------------------------------

const SCAM_RULES: { id: string; category: string; severity: "low" | "medium" | "high" | "critical"; patterns: readonly RegExp[]; title: string; explanation: string; action: string }[] = [
  {
    id: "scam.urgency",
    category: "pressure_tactics",
    severity: "medium",
    patterns: [
      /\b(act|respond|confirm|verify)\s+(now|immediately|today|right away)\b/i,
      /\bwithin\s+(24|48|72)\s*hours?\b/i,
      /\b(urgent|immediately)\b/i,
      /\baccount\s+will\s+be\s+(suspended|closed|locked|deleted)\b/i,
    ],
    title: "Creates pressure to act immediately",
    explanation:
      "The message uses urgency or a threat of losing access. Legitimate organisations usually give reasonable time and do not demand an immediate response.",
    action: "Slow down. Take at least ten minutes before acting, and verify through a channel the message did not provide.",
  },
  {
    id: "scam.credential_request",
    category: "credential_theft",
    severity: "critical",
    patterns: [
      /\b(password|passcode|pin)\b.{0,30}\b(enter|provide|confirm|send)\b/i,
      // Verb-first ordering is at least as common as the reverse, and the
      // pattern above cannot see it. "Confirm your password" is one of the most
      // frequent phishing phrasings there is.
      /\b(confirm|verify|provide|enter|submit|send|resend|re-?enter)\s+(your\s+)?(password|passcode|pin|security\s+code|sign[\s-]?in\s+details)\b/i,
      /\b(verify|confirm|update|reset)\s+your\s+(account|identity|details|credentials)\b/i,
      /\b(one[\s-]?time\s+(code|otp)|verification\s+code|security\s+code|2fa\s+code)\b/i,
      /\bsocial\s+security\s+number\b/i,
    ],
    title: "Asks for credentials or authentication codes",
    explanation:
      "No legitimate organisation will ask you to send a password, PIN or one-time authentication code by message. This is the single strongest indicator of phishing and account takeover.",
    action: "Do not enter anything on a page this message links to. Open the service yourself and change your password if you have already entered it.",
  },
  {
    id: "scam.payment",
    category: "financial_request",
    severity: "critical",
    patterns: [
      /\b(gift\s?card|itunes\s?card|google\s?play\s?card|prepaid\s?card)\b/i,
      /\b(wire\s?transfer|western\s?union|money\s?gram|zelle|venmo|cash\s?app)\b/i,
      /\b(pay|send|transfer)\s+(a\s+)?(fee|deposit|invoice)\b/i,
      /\bcrypto(currency|bitcoin)?\b.{0,30}\b(wallet|address)\b/i,
    ],
    title: "Requests payment or financial transfer",
    explanation:
      "Requests for gift cards, wire transfers or cryptocurrency are among the most reliable markers of fraud, because these payments cannot be reversed.",
    action: "Do not send money or gift cards. If this relates to a real account, contact the organisation through its official website, not the details in the message.",
  },
  {
    id: "scam.lure",
    category: "too_good_to_be_true",
    severity: "medium",
    patterns: [
      /\byou\s+ha(?:ve|ve)\s+won\b/i,
      /\b(claim|collect|redeem)\s+your\s+(prize|reward|winnings)\b/i,
      /\b(unexpected|inherited)\s+(money|inheritance)\b/i,
      /\b(guaranteed|returns?|profit)\b.{0,20}\b(invest|investment)\b/i,
      /\bno\s+experience\s+needed\b/i,
    ],
    title: "Offers a prize, job or investment that seems too good",
    explanation:
      "Unexpected prizes, work-from-home offers and guaranteed investment returns are standard lures used to move a conversation towards collecting money or personal details.",
    action: "Treat unexpected offers as suspicious until independently verified. Never pay a fee to receive a prize.",
  },
  {
    id: "scam.impersonation",
    category: "impersonation",
    severity: "high",
    patterns: [
      /\bthis\s+is\s+(an?\s+)?(official|urgent|automated|security)\s+(message|notification|alert)\b/i,
      /\bdear\s+(customer|valued|user|account\s+holder)\b/i,
      /\b(account|service)\s+(has\s+been\s+)?(suspended|locked|deactivated)\b/i,
    ],
    title: "Poses as an official or automated sender",
    explanation:
      "Claiming to be an official institution or an automated system is a common way to create authority. Real organisations rarely contact users this way.",
    action: "Contact the organisation using the number or website on your own statement, not the contact details in the message.",
  },
  {
    id: "scam.secrecy",
    category: "process_bypass",
    severity: "high",
    patterns: [
      /\b(do\s+not|don'?t)\s+(tell|inform|notify|alert)\b/i,
      /\bkeep\s+this\s+(confidential|secret)\b/i,
      /\bbypass\s+(the\s+)?(normal|usual|system|verification)\b/i,
    ],
    title: "Asks for secrecy or to bypass normal procedures",
    explanation:
      "Requests to keep a matter secret, or to skip verification, exist to stop you checking with anyone who would notice the problem.",
    action: "Tell someone you trust before acting. Genuine organisations do not require secrecy.",
  },
  {
    id: "scam.attachment",
    category: "malware_risk",
    severity: "medium",
    patterns: [
      /\b(attached|attachment|see\s+the\s+attached)\b/i,
      /\b(open|download|run|install)\s+the\s+(attached|file)\b/i,
      /\.(exe|scr|bat|cmd|vbs|hta|iso|apk)\b/i,
    ],
    title: "References an attachment or file",
    explanation:
      "Attachments, particularly executables or archives, can carry malware. Opening one is how many compromises begin.",
    action: "Do not open the attachment unless you were expecting this exact file from a known sender.",
  },
  {
    id: "scam.repeated_contact",
    category: "repeated_contact",
    severity: "medium",
    patterns: [
      /\b(i(?:'| ha)?ve\s+(already\s+)?(sent|tried|contacted))\b/i,
      /\bstop\s+ignoring\b/i,
      /\bwhy\s+do\s+you\s+not\s+(reply|respond)\b/i,
    ],
    title: "References previous unanswered contact",
    explanation:
      "Claiming prior contact you cannot find, or pressing you to respond, is a pressure tactic often used in repeated scam campaigns.",
    action: "Do not reply. If you are expecting correspondence, check your own inbox or account directly.",
  },
];

function analyzeMessage(ctx: AnalysisContext): ModuleAnalysisResult {
  const text = ctx.input;
  const findings: FindingDraft[] = [];
  const providers: ProviderOutcome[] = [
    { provider: "rules", status: "ok", detail: "Pattern-based scam indicator scan completed." },
  ];

  for (const rule of SCAM_RULES) {
    const matched = firstMatch(text, rule.patterns);
    if (!matched) continue;
    findings.push({
      id: rule.id,
      category: rule.category,
      severity: rule.severity,
      isSignal: true,
      title: rule.title,
      explanation: rule.explanation,
      evidence: `Matched phrase: "${matched}"`,
      recommendedAction: rule.action,
      excerpt: excerptAround(text, matched),
    });
  }

  // URLs inside the message are analysed too: a phishing message usually carries
  // the link that does the damage.
  const urls = extractUrls(text);
  const urlFindings: FindingDraft[] = [];
  for (const candidate of urls.slice(0, 5)) {
    const structure = analyzeUrlStructure(candidate);
    if (!structure) continue;
    for (const signal of structure.signals) {
      if (!signal.isSignal) continue;
      urlFindings.push({ ...signalToFinding(signal, candidate), category: "embedded_link" });
    }
  }
  findings.push(...urlFindings);

  const risk = classifyRisk(findings);
  const limitations = [
    "This is a pattern-based scan of the text you pasted. It cannot detect every scam, and a clean result is not a guarantee that a message is genuine.",
    "Fraudsters change their wording quickly, so an unfamiliar scam pattern may not be in the rule set.",
  ];
  const recommendedActions = [
    "Do not reply to the message, and do not act on it until you have verified it independently.",
    "If it came from someone you know, contact them through a different channel to confirm.",
  ];

  return {
    summary: buildMessageSummary(risk.level, findings, urls.length),
    risk,
    confidence: { level: findings.length > 1 ? "moderate" : "weak", caveat: CONFIDENCE_CAVEAT },
    findings,
    sources: [],
    providers,
    limitations,
    recommendedActions,
    structured: {
      indicatorsFound: findings.filter((f) => f.isSignal).length,
      categories: [...new Set(findings.filter((f) => f.isSignal).map((f) => f.category))],
      urlsFound: urls,
      matchedRules: findings.filter((f) => f.id).map((f) => f.id),
    },
  };
}

function buildMessageSummary(level: string, findings: FindingDraft[], urlCount: number): string {
  const signals = findings.filter((f) => f.isSignal);
  if (signals.length === 0) {
    return "No scam indicators from the rule set were found in this message. That is not proof that it is genuine.";
  }
  const cats = [...new Set(signals.map((f) => f.category))];
  return `${signals.length} scam indicator${signals.length === 1 ? "" : "s"} detected (${cats.join(", ")}), giving a "${level}" assessment${urlCount > 0 ? `. ${urlCount} link${urlCount === 1 ? "" : "s"} found and analysed` : ""}.`;
}

function firstMatch(text: string, patterns: readonly RegExp[]): string | null {
  for (const p of patterns) {
    const m = new RegExp(p.source, `${p.flags.replace("g", "")}g`).exec(text);
    if (m) return m[0].trim();
  }
  return null;
}

function excerptAround(text: string, match: string): string | null {
  const idx = text.indexOf(match);
  if (idx < 0) return null;
  const start = Math.max(0, idx - 60);
  const end = Math.min(text.length, idx + match.length + 60);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

function extractUrls(text: string): string[] {
  const out: string[] = [];
  const re = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && out.length < 10) {
    out.push(m[0].replace(/[.,;:!?]+$/, ""));
  }
  return out;
}

// --- Media -------------------------------------------------------------------

async function analyzeMedia(ctx: AnalysisContext, deps: AnalysisDeps): Promise<ModuleAnalysisResult> {
  const findings: FindingDraft[] = [];
  const providers: ProviderOutcome[] = [];

  providers.push({
    provider: "metadata",
    status: "ok",
    detail: "Container-level checks only: declared type and size limits were applied at upload.",
  });

  findings.push({
    category: "media",
    severity: "info",
    isSignal: false,
    title: "What this check can and cannot tell you",
    explanation:
      "Without a configured media-forensics provider, this analysis does not inspect pixels, audio or video for signs of manipulation. No statement about whether this media is genuine or synthetic is being made.",
    recommendedAction: "Treat media of unknown origin as unverified. Check for content credentials, and consider the source before trusting it.",
  });

  if (!deps.ai) {
    providers.push({
      provider: "media_forensics",
      status: "not_configured",
      detail: "No media-forensics provider is configured, so synthetic-media detection was not performed.",
    });
  } else {
    providers.push({
      provider: "media_forensics",
      status: "skipped",
      detail:
        "Media-forensics analysis requires a dedicated provider endpoint. The configured AI provider cannot perform forensic media analysis, so it was not attempted.",
    });
  }

  return {
    summary: "Media forensics is not available on this server, so this file was not analysed for manipulation. No conclusion about its authenticity is offered.",
    risk: classifyRisk([]),
    confidence: { level: "weak", caveat: CONFIDENCE_CAVEAT },
    findings,
    sources: [],
    providers,
    limitations: [
      "No synthetic-media or manipulation detection was performed.",
      "The absence of a finding here means the analysis was unavailable, not that the media is authentic.",
    ],
    recommendedActions: [
      "Look for content credentials where the publisher supports them.",
      "Consider the original source and whether independent outlets have corroborated it.",
    ],
    structured: { analyzed: false, reason: "no_media_forensics_provider" },
  };
}
