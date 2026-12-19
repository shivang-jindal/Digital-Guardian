/**
 * Text helpers for scam, privacy and moderation analysis.
 *
 * Pure string functions, shared so the server and any future worker agree on
 * exactly how a signal was detected. Heuristics here are deliberately
 * transparent: each one is a literal pattern a reviewer can read, and each
 * carries an explanation that says what it does and does not prove.
 */

/** Keywords that indicate pressure to act immediately. */
export const URGENCY_PATTERNS: readonly RegExp[] = [
  /\b(act|respond|reply|confirm|verify|validate)\s+(now|immediately|today|right\s+away|within\s+\d+\s*(hour|day|minute))/i,
  /\bwithin\s+(24|48|72)\s*hours?\b/i,
  /\bfinal\s+(notice|warning|reminder|attempt)\b/i,
  /\blast\s+(chance|opportunity|attempt)\b/i,
  /\b(urgent|immediately|asap)\b/i,
  /\baccount\s+will\s+be\s+(suspended|closed|locked|deleted|terminated)\b/i,
  /\bavoid\s+(suspension|closure|deletion|penalt)/i,
];

/** Requests for payment details, gift cards or transfers. */
export const PAYMENT_PATTERNS: readonly RegExp[] = [
  /\b(gift\s?card|itunes\s?card|google\s?play\s?card|steam\s?card|prepaid\s?card)\b/i,
  /\b(wire\s?transfer|bank\s?transfer|western\s?union|money\s?gram|zelle|venmo|cash\s?app|wise)\b/i,
  /\b(pay|send|transfer|remit)\s+(the\s+)?(fee|deposit|balance|invoice|amount)\b/i,
  /\b(credit|debit)\s+card\s+(number|details)\b/i,
  /\bprocessing\s+fee\b/i,
  /\b(rent|prize|fee)\s+(of|for)\s+[$£€]\s?\d/i,
  /\bcrypto(currency|bitcoin)?\b.{0,30}\b(wallet|address|deposit)\b/i,
];

/** Requests for credentials or authentication factors. */
export const CREDENTIAL_PATTERNS: readonly RegExp[] = [
  /\b(password|passcode|pass\s?word|pin)\b.{0,40}\b(enter|provide|confirm|send|share|type)\b/i,
  /\b(verify|confirm|validate|update|reset)\s+your\s+(account|identity|information|details|credentials)\b/i,
  /\b(one[\s-]?time\s+(code|otp|password)|verification\s+code|security\s+code|2fa\s+code|authenticator\s+code)\b/i,
  /\b(log\s?in|sign\s?in)\s+(to|via)\s+(this|the)\s+link\b/i,
  /\b(social\s+security\s+number|ssn|national\s+insurance\s+number|nino)\b/i,
  /\bdate\s+of\s+birth\b.{0,30}\b(confirm|verify|enter|provide)\b/i,
];

/** Impersonation of an institution, brand or authority. */
export const IMPERSONATION_PATTERNS: readonly RegExp[] = [
  /\b(official|government|department|agency|tax|irs|hmrc|court)\b/i,
  /\b(bank|banking)\b.{0,30}\b(suspended|blocked|locked|fraud|deactivated)\b/i,
  /\b(this\s+is\s+(an?\s+)?(official|urgent|automated|security)\s+(message|notification|alert))\b/i,
  /\b(dear\s+(customer|user|valued|member|beneficiary|account\s+holder))\b/i,
  /\b(ref\s+(number|case|id)|ticket\s+#|case\s+number)\s*[:#]/i,
];

/** Process-bypass and secrecy requests. */
export const BYPASS_PATTERNS: readonly RegExp[] = [
  /\b(do\s+not|don'?t)\s+(tell|inform|notify|mention\s+to|alert)\b/i,
  /\bkeep\s+this\s+(confidential|secret|between\s+us)\b/i,
  /\bdo\s+not\s+(call|contact)\s+(the\s+)?(support|customer\s+service|police)\b/i,
  /\bbypass\s+(the\s+)?(normal|usual|standard|system|verification)\b/i,
  /\buse\s+(this\s+)?(link|number|channel)\s+only\b/i,
];

/** Pressure applied by repeated unsolicited contact. */
export const REPEATED_CONTACT_PATTERNS: readonly RegExp[] = [
  /\b(i(?:'| a)?ve\s+(already\s+)?(sent|tried|contacted)\s+(you|twice|three|again))/i,
  /\b(stop\s+ignoring|why\s+do\s+you\s+not\s+(reply|respond))/i,
  /\b(this\s+is\s+)?(the\s+)?(last|time)\s+(you\s+)?(will|can)\s+(hear|contact|receive)\b/i,
  /\b(again|as\s+before|as\s+previously\s+(discussed|stated))\b/i,
];

/** Prize, job and investment lures. */
export const LURE_PATTERNS: readonly RegExp[] = [
  /\b(you\s+ha(?:ve|ve)\s+won|winner|congratulations\s+you)\b/i,
  /\b(claim|collect|redeem)\s+your\s+(prize|reward|gift|winnings|bonus)\b/i,
  /\b(unexpected|inherited|windfall)\s+(money|fund|inheritance)\b/i,
  /\b(return\s+shipment|failed\s+delivery|customs\s+fee|redelivery)\b.{0,30}\b(pay|fee|\d)/i,
  /\b(no\s+(experience|qualifications)\s+needed|work\s+from\s+home|earn\s+\$\d+)\b/i,
  /\b(invest|investment)\b.{0,40}\b(guaranteed|returns?|profit|daily|double)\b/i,
  /\b(affiliate|influencer|recruiter)\b.{0,30}\b(earn|payment|income)\b/i,
];

/** Attachment mentions. */
export const ATTACHMENT_PATTERNS: readonly RegExp[] = [
  /\b(attached|attachment|see\s+(the\s+)?(attached|file|document))\b/i,
  /\b(\.exe|\.scr|\.bat|\.cmd|\.js|\.vbs|\.hta|\.iso|\.img|\.apk|\.msi)\b/i,
  /\b(open|download|run|install)\s+the\s+(attached|file)\b/i,
  /\b(enable|allow)\s+(macros|content|editing)\b/i,
];

/**
 * Phrases that legitimately contain hostile-looking language: news reporting,
 * moderation discussion, education, counterspeech, or someone describing their
 * own experience. A single match here lowers confidence rather than excusing
 * the finding, because these contexts genuinely do reduce false positives.
 */
export const CONTEXTUAL_PATTERNS: readonly RegExp[] = [
  /\b(he\s+she|they)\s+(said|says|told|wrote)\b/i,
  /\b(quote|quoting|quoted)\b/i,
  /\b(according\s+to\s+(the\s+)?(report|article|news|police|court))\b/i,
  /\b(reported|allegedly|allegation|accused|charges?\s+against)\b/i,
  /\b(this\s+(is\s+)?(a\s+)?(scam|phishing|fraud|spam|abuse))\b/i,
  /\b(how\s+to|why\s+you\s+should|warning\s+about|awareness\s+of)\b/i,
  /\b(educational|for\s+awareness|training\s+(purposes|material))\b/i,
  /\b(mod|moderator|moderating|content\s+policy)\b/i,
  /\b(my\s+(story|experience)|i\s+(felt|was\s+bullied))\b/i,
];

/** Bigram-ish profanity and slur list for moderation. Intentionally short. */
export const INSULT_TERMS: readonly string[] = [
  "idiot", "moron", "stupid", "dumb", "loser", "pathetic", "worthless", "garbage",
  "trash", "scum", "disgusting", "clown", "fraud", "liar", "coward", "clueless",
];

/** Threats. Matched as whole words to avoid substrings inside other words. */
export const THREAT_TERMS: readonly string[] = [
  "kill", "murder", "shoot", "bomb", "hurt", "beat", "smash", "destroy",
  "die", "dead", "suicide", "kill yourself", "i'll find you", "come back",
];

export const SEXUAL_HARASSMENT_TERMS: readonly string[] = [
  "send nudes", "nudes", "sexual", "sexually", "undress", "explicit photo",
  "dick pic", "horny", "sugar daddy", "meet me alone",
];

export const HATE_TERMS: readonly string[] = [
  // Kept deliberately minimal and non-explicit: the categories exist to route
  // content to a human, and the full taxonomy is not reproduced in source.
  "subhuman", "vermin", "inferior race", "exterminate", "ethnic cleansing",
  "animals", "cockroaches", "infest", "parasites",
];

export const SPAM_PATTERNS: readonly RegExp[] = [
  /\b(click\s+here|buy\s+now|limited\s+time\s+offer|act\s+fast)\b/i,
  /\b(100%\s+(free|guaranteed)|risk[\s-]?free|double\s+your\s+money)\b/i,
  /\b(crypto|bitcoin|nft|forex|investment)\s+(signal|bot|group|opportunity)\b/i,
  /\b(buy\s+(cheap|now)|discount\s+\d{2,}%)\b/i,
  /\b(telegram|whatsapp|dm\s+me)\s+for\s+(details|info|more)\b/i,
];

export interface TextHit {
  /** Id of the pattern family that matched. */
  id: string;
  /** The matched substring, truncated. Useful for the "why" column. */
  match: string;
  index: number;
}

/**
 * Result of scanning text for pattern matches.
 *
 * Named `PatternScanResult` rather than `ScanResult` because the scan module
 * already owns `ScanResult` for antivirus results, and two different meanings
 * of "scan result" in one package is a reliable source of confusion.
 */
export interface PatternScanResult {
  hits: TextHit[];
  matchedCategories: string[];
}

function truncate(s: string, max = 60): string {
  const clean = s.replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

export function scanPatterns(text: string, patterns: readonly RegExp[], id: string): TextHit[] {
  const hits: TextHit[] = [];
  // Copy the patterns: a shared RegExp carrying lastIndex across calls would
  // make results depend on evaluation order.
  for (const re of patterns) {
    const regex = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
    let match: RegExpExecArray | null;
    while ((match = regex.exec(text)) !== null) {
      hits.push({ id, match: truncate(match[0]), index: match.index });
      if (match.index === regex.lastIndex) regex.lastIndex += 1;
      if (hits.length >= 25) return hits;
    }
  }
  return hits;
}

/**
 * Whole-word term scan: a term only matches when the characters on both sides
 * are not word characters, so "diet" is not "die" and "skilled" is not "kill".
 * Returns raw hits; wrap with `scanResult` when the `PatternScanResult` shape
 * is wanted.
 */
export function scanTerms(text: string, terms: readonly string[], id: string): TextHit[] {
  const hits: TextHit[] = [];
  const lower = text.toLowerCase();
  for (const term of terms) {
    const index = indexOfWholeTerm(lower, term.toLowerCase());
    if (index >= 0) {
      hits.push({ id, match: truncate(term), index });
    }
  }
  return hits;
}

/** First index of `term` in `haystack` that is bounded by non-word characters. */
function indexOfWholeTerm(haystack: string, term: string): number {
  if (term.length === 0) return -1;
  let from = 0;
  for (;;) {
    const index = haystack.indexOf(term, from);
    if (index === -1) return -1;
    const before = index === 0 ? "" : haystack[index - 1]!;
    const after = haystack[index + term.length] ?? "";
    const bounded = (char: string) => char === "" || !/[a-z0-9_]/.test(char);
    if (bounded(before) && bounded(after)) return index;
    from = index + 1;
  }
}

export function mergeScans(...results: PatternScanResult[]): PatternScanResult {
  const hits = results.flatMap((r) => r.hits);
  const matchedCategories = [...new Set(results.flatMap((r) => r.matchedCategories))];
  return { hits, matchedCategories };
}

export function scanResult(hits: TextHit[]): PatternScanResult {
  return { hits, matchedCategories: [...new Set(hits.map((h) => h.id))] };
}

export const EMPTY_SCAN: PatternScanResult = { hits: [], matchedCategories: [] };

/** --- Privacy policy analysis ------------------------------------------- */

/** Data categories a privacy policy is expected to disclose. */
export const PRIVACY_DISCLOSURE_TOPICS = [
  {
    id: "collect_personal",
    label: "Information collected",
    patterns: [/we\s+collect/i, /information\s+(we\s+)?collect/i, /personal\s+(data|information)/i],
  },
  {
    id: "purposes",
    label: "Purposes of use",
    patterns: [/we\s+use\s+(your\s+)?(data|information)/i, /purpose[s]?\s*[:of]/i, /in\s+order\s+to/i],
  },
  {
    id: "third_parties",
    label: "Sharing with third parties",
    patterns: [/third\s+part(y|ies)/i, /share\s+(your\s+)?(data|information)/i, /disclos/i, /sell(?:ing)?\s+(your\s+)?(data|information|personal)/i],
  },
  {
    id: "retention",
    label: "Retention and deletion",
    patterns: [/retain/i, /retention\s+period/i, /delet(?:e|ion)/i, /how\s+long\s+we\s+(keep|store)/i],
  },
  {
    id: "advertising",
    label: "Advertising and tracking",
    patterns: [/advertis/i, /targeted\s+advert/i, /tracking\s+technolog/i, /behavou?ral\s+advert/i, /third[\s-]?party\s+cookie/i],
  },
  {
    id: "user_rights",
    label: "Your rights and controls",
    patterns: [/your\s+rights/i, /access\s+(your|the)\s+(data|information)/i, /opt[\s-]?out/i, /withdraw\s+consent/i, /data\s+portab/i],
  },
  {
    id: "international_transfers",
    label: "International data transfers",
    patterns: [/international\s+transfer/i, /standard\s+contractual\s+clause/i, /\bsccs?\b/i, /transferred\s+(to|outside)/i, /adequacy\s+decision/i],
  },
  {
    id: "security",
    label: "Security measures",
    patterns: [/we\s+(use|maintain|implement)[^.]*(security|encryption)/i, /encryption/i, /security\s+measures/i],
  },
  {
    id: "children",
    label: "Children's data",
    patterns: [/children/i, /minors?\b/i, /\bunder\s+(the\s+age\s+of\s+)?1[38]\b/i],
  },
  {
    id: "automated_decisions",
    label: "Automated decision-making and profiling",
    patterns: [/automated\s+decision/i, /profiling/i, /\bprofiling\b/i, /algorithmic\s+decision/i],
  },
] as const;

export function analyzePolicyDisclosures(text: string): {
  present: { id: string; label: string }[];
  missing: { id: string; label: string }[];
} {
  const present: { id: string; label: string }[] = [];
  const missing: { id: string; label: string }[] = [];
  for (const topic of PRIVACY_DISCLOSURE_TOPICS) {
    const found = topic.patterns.some((p) => new RegExp(p.source, p.flags).test(text));
    if (found) present.push({ id: topic.id, label: topic.label });
    else missing.push({ id: topic.id, label: topic.label });
  }
  return { present, missing };
}

/**
 * Send a phrase to the reader to double-check, without asserting it is a
 * violation. These are "look here" prompts, not verdicts.
 */
export const AMBIGUOUS_POLICY_PHRASES: readonly { id: string; phrase: RegExp; note: string }[] = [
  {
    id: "third_party_sale",
    phrase: /\bsell\b[^.]{0,40}\b(personal\s+(data|information)|information)\b/i,
    note: "The policy appears to permit selling personal information. Check whether it names an opt-out and which categories are involved.",
  },
  {
    id: "broad_sharing",
    phrase: /\bshare\b[^.]{0,60}\b(partners?|affiliates?|third\s+parties)\b/i,
    note: "Check whether 'partners' is defined. Broad wording can cover a large number of recipients.",
  },
  {
    id: "indefinite_retention",
    phrase: /\b(as\s+long\s+as\s+(necessary|needed)|for\s+(as\s+long\s+as|legitimate)\s+business\s+purposes|indefinitely)\b/i,
    note: "Retention is described in general terms rather than a specific period. Consider asking for the concrete schedule.",
  },
  {
    id: "unclear_consent_basis",
    phrase: /(legitimate\s+interests|as\s+we\s+see\s+fit|for\s+purposes\s+we\s+consider)/i,
    note: "This is broad self-assessment language. You may want to know which specific interests are relied on.",
  },
  {
    id: "user_data_pooled",
    phrase: /\b(combine|aggregate|pool)\b[^.]{0,40}\b(information\s+)?(from\s+)?(other\s+sources|third\s+parties)/i,
    note: "Information from other sources is combined with yours. Worth knowing which sources.",
  },
];

export interface AmbiguousPhrase {
  id: string;
  note: string;
  excerpt: string;
}

/** Returns each ambiguous phrase with a short excerpt around the match. */
export function findAmbiguousPolicyPhrases(text: string): AmbiguousPhrase[] {
  const results: AmbiguousPhrase[] = [];
  for (const item of AMBIGUOUS_POLICY_PHRASES) {
    const regex = new RegExp(item.phrase.source, `${item.phrase.flags}g`);
    const match = regex.exec(text);
    if (!match) continue;
    const start = Math.max(0, match.index - 80);
    const end = Math.min(text.length, match.index + match[0].length + 80);
    results.push({
      id: item.id,
      note: item.note,
      excerpt: truncate(text.slice(start, end), 180),
    });
  }
  return results;
}

/** Tracker script filenames detectable from a page's public HTML. */
export const KNOWN_TRACKER_SIGNATURES: readonly { id: string; label: string; patterns: RegExp[] }[] = [
  { id: "google_analytics", label: "Google Analytics", patterns: [/google-analytics\.com/i, /gtag\(/i, /ga\('create'/i] },
  { id: "google_tag_manager", label: "Google Tag Manager", patterns: [/googletagmanager\.com/i] },
  { id: "facebook_pixel", label: "Meta Pixel", patterns: [/connect\.facebook\.net/i, /fbq\('init'/i] },
  { id: "hotjar", label: "Hotjar", patterns: [/static\.hotjar\.com/i, /hjSiteSettings/i] },
  { id: "segment", label: "Segment", patterns: [/cdn\.segment\.com/i] },
  { id: "intercom", label: "Intercom", patterns: [/widget\.intercom\.io/i] },
  { id: "mixpanel", label: "Mixpanel", patterns: [/cdn\.mxpnl\.com/i, /mixpanel\./i] },
  { id: "clarity_ms", label: "Microsoft Clarity", patterns: [/clarity\.ms/i] },
  { id: "amplitude", label: "Amplitude", patterns: [/api2\.amplitude\.com/i] },
];

/** Security headers worth checking, with why each matters. */
export const SECURITY_HEADERS: readonly { id: string; label: string; why: string }[] = [
  { id: "strict-transport-security", label: "Strict-Transport-Security", why: "Forces browsers to use HTTPS for this domain." },
  { id: "content-security-policy", label: "Content-Security-Policy", why: "Limits which scripts and resources the page may load, reducing the impact of injected scripts." },
  { id: "x-frame-options", label: "X-Frame-Options", why: "Prevents the page being embedded in a frame for clickjacking." },
  { id: "x-content-type-options", label: "X-Content-Type-Options", why: "Stops browsers from guessing a file's type, which can enable script execution." },
  { id: "referrer-policy", label: "Referrer-Policy", why: "Controls how much of the current URL is shared when following links." },
  { id: "permissions-policy", label: "Permissions-Policy", why: "Restricts access to powerful browser features such as camera or microphone." },
];

/** Element shape of SECURITY_HEADERS, for modules that report on gaps. */
export type SecurityHeaderInfo = (typeof SECURITY_HEADERS)[number];

/** Cookie declarations we can recognise from a raw Set-Cookie header. */
export function describeCookie(setCookieValue: string): {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
} | null {
  const parts = setCookieValue.split(";").map((p) => p.trim());
  const first = parts[0] ?? "";
  const eq = first.indexOf("=");
  if (eq <= 0) return null;
  const name = first.slice(0, eq);
  const attrs = parts.slice(1).join(";").toLowerCase();
  const sameSiteMatch = attrs.match(/samesite=([a-z]+)/);
  return {
    name,
    secure: /;\s*secure(\b|;|$)/.test(`;${attrs}`) || attrs.includes("secure"),
    httpOnly: attrs.includes("httponly"),
    sameSite: sameSiteMatch?.[1] ?? null,
  };
}

/**
 * Deterministic id for an input, used to de-duplicate identical submissions
 * within an organisation without leaking the input itself.
 */
export function stableId(parts: string[]): string {
  // FNV-1a, 64-bit as two 32-bit halves. Not cryptographic: this is a bucket
  // key, never an authentication or integrity value.
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (const part of parts) {
    for (let i = 0; i < part.length; i++) {
      const c = part.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193) >>> 0;
      h2 = (h2 + Math.imul(c ^ 0x5bf03635, 0x85ebca6b)) >>> 0;
    }
  }
  return `${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

/** Redact a secret-looking string for logs and report footers. */
export function redact(value: string | null | undefined): string {
  if (!value) return "";
  if (value.length <= 8) return "***";
  return `${value.slice(0, 3)}***${value.slice(-2)}`;
}
