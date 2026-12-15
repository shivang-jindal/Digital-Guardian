/**
 * MODERATE - AI-assisted triage of potentially harmful content.
 *
 * This module produces *indicators for human review*, never a verdict. Design
 * constraints that follow from that:
 *
 *  - Categories are signals, not findings of guilt. The output says "these
 *    patterns matched" and recommends a review priority, nothing more.
 *  - Counter-speech, quotation, reporting, education and discussion genuinely
 *    contain hostile language. When those contextual markers are present the
 *    severity is reduced and the reduction is stated in the finding itself,
 *    rather than silently.
 *  - Self-harm references are treated as a "seek human help" prompt, never as
 *    a disciplinary signal. The product does not generate diagnoses.
 *  - No automated suspension, expulsion or termination can originate here. The
 *    only outcomes this module produces are queue entries for a human.
 */

import {
  type AnalysisContext,
  type AnalysisDeps,
  CONTEXTUAL_PATTERNS,
  type FindingDraft,
  HATE_TERMS,
  INSULT_TERMS,
  type ModuleAdapter,
  type ModuleAnalysisResult,
  type ProviderOutcome,
  type TextHit,
  scanPatterns,
  scanTerms,
  SEXUAL_HARASSMENT_TERMS,
  SPAM_PATTERNS,
  THREAT_TERMS,
} from "@nalorel/shared";
import { classifyRisk, CONFIDENCE_CAVEAT } from "@nalorel/shared";

interface CategoryRule {
  id: string;
  category: string;
  severity: "low" | "medium" | "high" | "critical";
  title: string;
  explanation: string;
  action: string;
  /** Terms matched as whole words rather than patterns. */
  terms?: readonly string[];
  patterns?: readonly RegExp[];
}

const CATEGORY_RULES: CategoryRule[] = [
  {
    id: "threat",
    category: "threat",
    severity: "critical",
    title: "Possible threatening language",
    explanation:
      "The content contains language that reads as a threat of harm. Even used jokingly or in quotation, this warrants prompt human review, because intent cannot be determined automatically.",
    action: "Review promptly. If there is an immediate risk of harm, follow your organisation's escalation procedure.",
    terms: THREAT_TERMS,
    patterns: [
      /\b(?:i\s+will|i['’]ll)\s+(?:kill|hurt|find)\s+you\b/i,
      /\byou\s+should\s+die\b/i,
      /\bgo\s+die\b/i,
    ],
  },
  {
    id: "sexual_harassment",
    category: "sexual_harassment",
    severity: "high",
    title: "Possible sexual harassment indicators",
    explanation:
      "The content contains sexual language directed at someone. Context matters enormously here, so this is an indicator for review rather than a finding.",
    action: "Review in context. Sexual content directed at a person usually warrants action; educational or clinical discussion usually does not.",
    terms: SEXUAL_HARASSMENT_TERMS,
  },
  {
    id: "hate",
    category: "hate",
    severity: "high",
    title: "Possible discriminatory or dehumanising language",
    explanation:
      "The content contains terms that dehumanise people based on a protected characteristic. Reviewers should check whether this is a slur being used, reported, or condemned.",
    action: "Review in context, paying attention to whether the language is being endorsed, reported or criticised.",
    terms: HATE_TERMS,
  },
  {
    id: "repeated_contact",
    category: "repeated_contact",
    severity: "medium",
    title: "Possible repeated unwanted contact",
    explanation:
      "The content references previous unanswered messages, which can indicate persistent unwanted contact.",
    action: "Check the wider conversation history if available before deciding.",
    patterns: [
      /\b(i(?:'| ha)?ve\s+(already\s+)?(sent|tried|contacted|emailed|messaged)\s+(you|twice|three|again))\b/i,
      /\bstop\s+ignoring\b/i,
      /\bwhy\s+do\s+you\s+not\s+(reply|respond|answer)\b/i,
      /\b(this\s+is\s+)?the\s+(last|time)\s+you\s+(will|can)\s+(hear|contact|receive)\b/i,
      /\bas\s+(previously\s+)?(discussed|stated|mentioned)\b/i,
    ],
  },
  {
    id: "manipulation",
    category: "manipulation",
    severity: "medium",
    title: "Possible manipulative or coercive messaging",
    explanation:
      "The content uses pressure, obligation or guilt to influence the recipient's behaviour. This pattern is common in grooming and in some fraud attempts.",
    action: "Review the relationship context. Repeated pressure across messages is more concerning than a single instance.",
    patterns: [
      /\byou\s+(owe|don't\s+owe)\s+me\b/i,
      /\bif\s+you\s+(really|truly)\s+(loved|cared)\s+(about\s+)?(me|us)\b/i,
      /\byou\s+owe\s+(it\s+)?to\s+me\b/i,
      /\b(after\s+all\s+i(?:'| ha)ve)\s+(done|given|helped)\b/i,
      /\b(no\s+one|everyone)\s+(will|would)\s+(believe|trust)\s+you\b/i,
    ],
  },
  {
    id: "harassment",
    category: "harassment",
    severity: "medium",
    title: "Possible harassing or insulting language",
    explanation:
      "The content contains personal insults. Insults are extremely common in ordinary disagreement, so this on its own is weak evidence of a policy breach.",
    action: "Review tone, frequency and the relationship between the parties before acting.",
    patterns: [
      /\b(you\s+are|you're)\s+(so\s+)?(pathetic|useless|worthless|disgusting|hideous)\b/i,
      /\b(nobody|no\s+one)\s+(likes|wants|needs)\s+you\b/i,
      /\bwhat\s+is\s+wrong\s+with\s+you\b/i,
    ],
  },
  {
    id: "insult",
    category: "insult",
    severity: "low",
    title: "Insulting language present",
    explanation: "The content contains an insulting term.",
    action: "Consider alongside frequency, severity and whether the parties are peers in a disagreement.",
    terms: INSULT_TERMS,
  },
  {
    id: "spam",
    category: "spam",
    severity: "low",
    title: "Possible unsolicited promotional content",
    explanation:
      "The content matches common unsolicited-promotion patterns. Spam is disruptive rather than harmful, and is normally handled by filtering rather than enforcement.",
    action: "Consider filtering rather than disciplinary action.",
    patterns: SPAM_PATTERNS,
  },
];

/**
 * Language that indicates the hostile content may be quoted, reported,
 * educational, or counterspeech. Reduces severity, and says so out loud.
 * Applied per-message via `scanPatterns` in `run`.
 */
export const moderateAdapter: ModuleAdapter = {
  module: "moderate",

  async run(ctx: AnalysisContext, deps: AnalysisDeps): Promise<ModuleAnalysisResult> {
    const text = ctx.input;
    const providers: ProviderOutcome[] = [];
    const findings: FindingDraft[] = [];
    const matchedCategories: string[] = [];

    // Legitimate context reduces, but never eliminates, severity.
    const contextHits = scanPatterns(text, CONTEXTUAL_PATTERNS, "context");
    const hasContextualFraming = contextHits.length > 0;

    for (const rule of CATEGORY_RULES) {
      let hits: TextHit[] = [];
      if (rule.terms) hits.push(...scanTerms(text, rule.terms, rule.id));
      if (rule.patterns) hits.push(...scanPatterns(text, rule.patterns, rule.id));
      if (hits.length === 0) continue;

      matchedCategories.push(rule.category);

      // Severity adjustment for legitimate context, floored at "low".
      const severity = hasContextualFraming ? soften(rule.severity) : rule.severity;
      const uniqueHits = dedupeHits(hits);

      findings.push({
        id: rule.id,
        category: rule.category,
        severity,
        isSignal: true,
        title: hasContextualFraming ? `${rule.title} (in a context that may be legitimate)` : rule.title,
        explanation:
          rule.explanation +
          (hasContextualFraming
            ? ` Note: the message also contains framing that often accompanies quotation, reporting or discussion, so this may be a false positive. ${
                uniqueHits[0] ? `Matched: "${uniqueHits[0].match}".` : ""
              }`
            : uniqueHits[0]
              ? `Matched: "${uniqueHits[0].match}".`
              : ""),
        evidence: `${uniqueHits.length} matching pattern${uniqueHits.length === 1 ? "" : "s"}`,
        recommendedAction: rule.action,
        // Excerpt is stored for the reviewer and is access-controlled; it is
        // never copied into notifications or dashboard summaries.
        excerpt: excerptAround(text, uniqueHits[0]?.match ?? "") ?? undefined,
      });
    }

    // Self-harm mentions are surfaced for human support, never as enforcement.
    const selfHarm = scanPatterns(
      text,
      [/\b(kill|hurt|harm)\s+(myself|yourself|themselves)\b/i, /\bsuicid(e|al)\b/i, /\bself[\s-]?harm\b/i, /\bend\s+(my|my)\s+life\b/i],
      "self_harm_reference",
    );
    if (selfHarm.length > 0) {
      findings.push({
        id: "self_harm_reference",
        category: "self_harm_reference",
        // Not a risk signal for enforcement purposes: this is a support prompt.
        severity: "info",
        isSignal: false,
        title: "This message may reference self-harm",
        explanation:
          "The content mentions self-harm. This product does not assess or diagnose mental health, and this flag exists only so that a human can respond supportively. It is not a moderation offence and should never be treated as one.",
        recommendedAction:
          "If a person may be at risk, follow your organisation's safeguarding procedure and consider involving a trained support contact.",
        evidence: `Matched: "${selfHarm[0]?.match ?? ""}"`,
      });
    }

    if (deps.ai) {
      providers.push({
        provider: "ai",
        status: "ok",
        detail: "Deterministic pattern rules were applied. The AI provider is reserved for the Protect and Verify modules and is not used to classify content for enforcement.",
      });
    } else {
      providers.push({
        provider: "rules",
        status: "ok",
        detail: "Pattern-based triage completed. No AI classification was used, which is the intended design for moderation triage.",
      });
    }

    const risk = classifyRisk(findings);

    if (findings.length === 0) {
      return {
        summary: "No content categories from the review rule set were matched. This is a low-priority result, not a clearance: it does not mean the content is acceptable in every context.",
        risk,
        confidence: { level: "weak", caveat: CONFIDENCE_CAVEAT },
        findings: [
          {
            category: "moderation",
            severity: "info",
            isSignal: false,
            title: "No rule-set categories matched",
            explanation:
              "The rule set covers common patterns only. Subtle, contextual or novel abuse may not be detected, and a clean result here should not be read as approval of the content.",
            recommendedAction: "Use human judgement if the content was reported by someone affected by it.",
          },
        ],
        sources: [],
        providers,
        limitations: [
          "Pattern rules cannot determine intent, context or impact. Only a human reviewer can.",
          "Language that is abusive in one context may be entirely legitimate in another.",
        ],
        recommendedActions: [],
        structured: { categories: [], requiresHumanReview: true, reviewPriority: "low" },
      };
    }

    // Anything with a high or critical indicator goes to the front of the queue.
    const priority = findings.some((f) => f.severity === "critical" || f.severity === "high")
      ? "high"
      : findings.some((f) => f.severity === "medium")
        ? "medium"
        : "low";

    return {
      summary: `${findings.length} content categor${findings.length === 1 ? "y was" : "ies were"} flagged for human review: ${matchedCategories.join(", ")}. Suggested priority: ${priority}.`,
      risk,
      confidence: {
        level: hasContextualFraming ? "weak" : "moderate",
        caveat:
          `${CONFIDENCE_CAVEAT} Moderation indicators are especially prone to context sensitivity.`,
      },
      findings,
      sources: [],
      providers,
      limitations: [
        "These are indicators for human review, not findings that a policy was broken.",
        "Only a trained reviewer can decide whether this content should result in any action.",
        "Context is not available to the rule set, so quoted, educational, reported and counterspeech content will generate false positives.",
        "No automated suspension, expulsion or termination can result from this analysis.",
      ],
      recommendedActions: [
        "Assign a moderator to review this in context before any action is considered.",
        "Keep the original AI assessment and the human decision distinguishable in the case record.",
      ],
      structured: {
        categories: matchedCategories,
        reviewPriority: priority,
        requiresHumanReview: true,
        hasContextualFraming,
        contextualExamples: contextHits.slice(0, 3).map((h) => h.match),
      },
    };
  },
};

function soften(severity: "low" | "medium" | "high" | "critical"): "low" | "medium" | "high" | "critical" {
  switch (severity) {
    case "critical":
      return "high";
    case "high":
      return "medium";
    case "medium":
      return "low";
    case "low":
      return "low";
  }
}

function dedupeHits(hits: TextHit[]): TextHit[] {
  const seen = new Set<string>();
  return hits.filter((h) => {
    const key = `${h.id}:${h.match.toLowerCase()}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function excerptAround(text: string, match: string): string | null {
  if (!match) return null;
  const idx = text.toLowerCase().indexOf(match.toLowerCase());
  if (idx < 0) return null;
  const start = Math.max(0, idx - 80);
  const end = Math.min(text.length, idx + match.length + 80);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}
