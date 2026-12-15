/**
 * Pure URL structural analysis.
 *
 * IMPORTANT: everything in this file is *passive*. It parses a string and
 * compares it against patterns. It never opens a connection. Results are
 * warning indicators only - a structurally odd URL is not proof of fraud, and
 * a clean one is not proof of safety. The active, network-touching checks live
 * behind the SSRF-guarded fetcher in the server package.
 *
 * No I/O and no dependencies, so all of it is unit-testable.
 */

import type { FindingSeverity } from "./enums";

/** Schemes we will ever accept as user input. `javascript:`, `data:`, `file:` etc. are rejected. */
export const ALLOWED_SCHEMES = ["http:", "https:"] as const;

export interface UrlParseResult {
  ok: boolean;
  url: URL | null;
  /** Why parsing failed, for user-facing messages. Never echoes the raw input. */
  error?: string;
}

export function parseUrl(input: string): UrlParseResult {
  const trimmed = input.trim();
  if (!trimmed) return { ok: false, url: null, error: "Enter a URL." };
  // A bare "example.com" is a common user input; assume https rather than failing.
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `https://${trimmed}`;

  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return { ok: false, url: null, error: "That does not look like a valid URL." };
  }

  if (!(ALLOWED_SCHEMES as readonly string[]).includes(url.protocol)) {
    return {
      ok: false,
      url: null,
      error: `Only http and https URLs can be analysed (received "${url.protocol.replace(":", "")}").`,
    };
  }
  if (!url.hostname) {
    return { ok: false, url: null, error: "The URL has no hostname." };
  }
  return { ok: true, url };
}

export interface StructuralSignal {
  id: string;
  severity: FindingSeverity;
  isSignal: boolean;
  title: string;
  explanation: string;
  recommendedAction: string;
}

/**
 * Multi-label public suffixes we treat as single suffixes when deriving the
 * registrable domain. This is intentionally a short curated list rather than
 * the full Public Suffix List: a false "registrable domain" only affects
 * brand-lookalike scoring, never an authorization decision.
 */
export const MULTI_LABEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "co.nz", "net.nz", "org.nz", "govt.nz",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
  "com.br", "net.br", "org.br", "gov.br",
  "co.za", "org.za", "net.za", "gov.za",
  "co.in", "net.in", "org.in", "gov.in", "ac.in",
  "co.kr", "or.kr", "go.kr",
  "com.mx", "com.ar", "com.co", "com.pe", "com.uy",
  "com.sg", "com.hk", "com.tw", "com.my", "com.ph", "com.vn", "com.tr",
  "com.cn", "net.cn", "org.cn", "gov.cn",
  "com.pl", "com.ua", "com.ru", "co.il", "com.sa", "com.eg", "co.id",
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
]);

/**
 * Registrable domain ("example.co.uk" from "login.example.co.uk:8443/path").
 * Returns the full host when it is already an IP literal.
 */
export function registrableDomain(host: string): string {
  const normalized = host.toLowerCase().replace(/\.$/, "");
  if (isIpLiteral(normalized)) return normalized;

  const labels = normalized.split(".");
  if (labels.length <= 2) return normalized;

  const lastTwo = labels.slice(-2).join(".");
  const lastThree = labels.slice(-3).join(".");
  if (labels.length >= 3 && MULTI_LABEL_SUFFIXES.has(lastThree)) {
    return labels.slice(-4).join(".");
  }
  if (MULTI_LABEL_SUFFIXES.has(lastTwo)) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

/** True for a literal IPv4 address in any of the notations browsers accept. */
export function isIpLiteral(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (IPV4_RE.test(h)) return true;
  // Single 32-bit integer, e.g. http://2130706433/
  if (/^\d+$/.test(h) && h.length > 0 && Number(h) <= 0xffffffff) return true;
  // Hexadecimal, e.g. http://0x7f000001/
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  // Octal-ish dotted, e.g. http://0177.0.0.1/
  if (/^0[0-7]+\.[0-7.]+$/.test(h)) return true;
  return false;
}

/** Languages/scripts used to detect a mixed-script (homograph) hostname. */
function scriptOf(char: string): "latin" | "greek" | "cyrillic" | "other" {
  const c = char.codePointAt(0) ?? 0;
  if (c >= 0x41 && c <= 0x5a) return "latin";
  if (c >= 0x61 && c <= 0x7a) return "latin";
  if (c >= 0xc0 && c <= 0x24f) return "latin";
  if (c >= 0x370 && c <= 0x3ff) return "greek";
  if (c >= 0x400 && c <= 0x4ff) return "cyrillic";
  if (c >= 0x1e00 && c <= 0x1eff) return "latin"; // latin extended additional
  return "other";
}

/**
 * Homograph / mixed-script detection.
 *
 * A hostname that mixes Greek and Latin characters is one of the most common
 * ways a lookalike domain is constructed, so it is worth a warning. This is an
 * indicator, not proof: some legitimate internationalised domains use more than
 * one script across the whole domain.
 */
export function detectMixedScript(host: string): { mixed: boolean; scripts: string[] } {
  const scripts = new Set<string>();
  for (const char of host) {
    if (/[.\-]/.test(char)) continue;
    const s = scriptOf(char);
    if (s !== "other") scripts.add(s);
  }
  return { mixed: scripts.size > 1, scripts: [...scripts].sort() };
}

/**
 * Levenshtein distance, capped for short domains.
 */
export function editDistance(a: string, b: string, max = 4): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const rows: number[][] = [];
  for (let i = 0; i <= a.length; i++) rows.push([i, ...new Array<number>(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) rows[0]![j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const del = rows[i - 1]![j]! + 1;
      const ins = rows[i]![j - 1]! + 1;
      const sub = rows[i - 1]![j - 1]! + cost;
      rows[i]![j] = Math.min(del, ins, sub);
    }
  }
  return rows[a.length]![b.length]!;
}

/**
 * A small set of widely impersonated brands. Used only to raise a warning and
 * to tell the user what the real domain is - never to declare a URL malicious.
 */
export const PROTECTED_BRANDS = [
  "paypal.com", "apple.com", "icloud.com", "microsoft.com", "outlook.com",
  "office365.com", "live.com", "google.com", "gmail.com", "amazon.com",
  "netflix.com", "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com",
  "twitter.com", "tiktok.com", "snapchat.com", "discord.com", "steamcommunity.com",
  "roblox.com", "chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com",
  "hsbc.co.uk", "barclays.co.uk", "santander.co.uk", "natwest.com", "monzo.com",
  "revolut.com", "coinbase.com", "binance.com", "kraken.com", "wise.com",
  "dhl.com", "fedex.com", "ups.com", "usps.com", "royalmail.com",
];

export interface BrandSimilarity {
  brand: string;
  distance: number;
  /** Same registrable domain => not a lookalike at all. */
  identical: boolean;
}

/**
 * Compare a domain against the brand list using both string distance and a
 * character-swap check ("amaz0n", "paypa1").
 */
/**
 * Levenshtein distance on raw strings.
 *
 * An attacker can trivially defeat this with one extra character, which is why
 * the caller compares the *dehydrated* forms below rather than the raw domain.
 */

/**
 * Fold a domain to a comparable form: lowercase, strip a leading `www`, and
 * map the character substitutions that homograph domains actually use
 * (digit-for-letter and vice versa) back to letters.
 *
 * "paypa1-secure" and "paypal-secure" both reduce to "paypalsecure", so a plain
 * string distance would miss them while this normalisation catches them.
 */
export function dehydrateDomain(domain: string): string {
  return domain
    .toLowerCase()
    .replace(/^www\./, "")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/4/g, "a")
    .replace(/7/g, "t")
    .replace(/8/g, "b")
    .replace(/[^a-z]/g, "");
}

/**
 * Compare the whole hostname, label by label, rather than only the registrable
 * domain.
 *
 * A phishing host usually puts the impersonated brand in a non-final label:
 * `paypa1-secure.com` has "example" as its registrable domain, but the brand
 * lives in the first label. Comparing only the registrable domain is exactly how
 * that bypasses naive lookalike detection.
 */
export function findBrandLookalikes(host: string, brands: readonly string[] = PROTECTED_BRANDS): BrandSimilarity[] {
  const domain = registrableDomain(host);
  const labels = domain.split(".");
  const bareLabels = labels.map((label) => dehydrateDomain(label));
  const results: BrandSimilarity[] = [];

  for (const brand of brands) {
    if (domain === brand) {
      results.push({ brand, distance: 0, identical: true });
      continue;
    }

    // Compare against the brand's distinctive label, not the whole domain, so
    // "paypal" from "paypal.com" is what has to appear.
    const brandLabel = dehydrateDomain(brand.split(".")[0] ?? brand);
    if (brandLabel.length < 4) continue;

    // Containment within any label is the strongest signal: attackers pad with
    // separators and filler around the brand.
    if (bareLabels.some((label) => label.length >= brandLabel.length && label.includes(brandLabel))) {
      results.push({ brand, distance: 0, identical: false });
      continue;
    }

    // Otherwise fall back to edit distance on the label that is closest.
    let best = 99;
    for (const label of bareLabels) {
      if (label.length < 4) continue;
      best = Math.min(best, editDistance(label, brandLabel, 4));
    }
    if (best <= 2) results.push({ brand, distance: best, identical: false });
  }

  // Strongest first, so the report names the most likely intended brand.
  return results.sort((a, b) => a.distance - b.distance);
}

/** TLDs that are disproportionately used for abuse. Indicator only. */
export const HIGH_RISK_TLDS = new Set([
  "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link",
  "work", "rest", "loan", "download", "racing", "stream", "date", "faith",
  "party", "review", "country", "science", "cricket", "win", "bid", "trade",
]);

/** URL shorteners hide the real destination. */
export const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "lnkd.in", "t.ly", "short.io",
]);

/** Query parameters commonly used in open-redirect or phishing chains. */
const REDIRECT_PARAMS = ["url", "redirect", "redirect_uri", "next", "return", "returnurl", "dest", "destination", "continue", "goto", "u", "target", "out", "to"];

export interface UrlStructureReport {
  signals: StructuralSignal[];
  domain: string;
  isIpHost: boolean;
  isShortener: boolean;
  punycode: boolean;
  subdomainDepth: number;
}

/**
 * The full passive analysis. Returns signals only; no network access, no
 * reputation data. The Detect module layers reputation and (when explicitly
 * enabled) an SSRF-guarded fetch on top of this.
 */
export function analyzeUrlStructure(input: string, brands: readonly string[] = PROTECTED_BRANDS): UrlStructureReport | null {
  const parsed = parseUrl(input);
  if (!parsed.ok || !parsed.url) return null;
  const url = parsed.url;
  const signals: StructuralSignal[] = [];
  const host = url.hostname.toLowerCase();

  const domain = registrableDomain(host);
  const isIpHost = isIpLiteral(host);

  // Embedded credentials: "https://paypal.com@evil.example" reads like PayPal
  // in the address bar but the real host is evil.example.
  if (url.username || url.password) {
    signals.push({
      id: "url.userinfo",
      severity: "high",
      isSignal: true,
      title: "URL contains embedded credentials before the hostname",
      explanation:
        "The part before the @ sign is treated as a username by browsers, and the actual site being visited is the part after it. Phishing links use this to look like a familiar domain.",
      recommendedAction: "Read the true domain: it is the text immediately before the first single slash after the @.",
    });
  }

  if (isIpHost) {
    signals.push({
      id: "url.ip_host",
      severity: "medium",
      isSignal: true,
      title: "The link points at a raw IP address instead of a domain name",
      explanation: "Legitimate consumer services almost always use a domain name. Raw addresses are common in phishing kits and malware droppers.",
      recommendedAction: "Treat the destination as unverified and do not enter credentials or payment details.",
    });
  }

  const mixed = detectMixedScript(host);
  if (mixed.mixed) {
    signals.push({
      id: "url.mixed_script",
      severity: "high",
      isSignal: true,
      title: `The hostname mixes ${mixed.scripts.join(" and ")} characters`,
      explanation:
        "Letters from different alphabets that look identical are used to imitate a familiar domain while registering a different one.",
      recommendedAction: "Verify the domain through a channel you already trust rather than through this link.",
    });
  }

  const punycode = host.includes("xn--");
  if (punycode) {
    signals.push({
      id: "url.punycode",
      severity: "medium",
      isSignal: true,
      title: "The domain is an internationalised (punycode) name",
      explanation:
        "Punycode domains can render as text that closely resembles a well-known brand. Some legitimate sites use them, so this is not evidence of fraud on its own.",
      recommendedAction: "Check the registrable domain carefully before trusting the page.",
    });
  }

  const lookalikes = findBrandLookalikes(host, brands).filter((r) => !r.identical);
  if (lookalikes.length > 0) {
    const best = lookalikes[0]!;
    signals.push({
      id: "url.brand_lookalike",
      severity: "high",
      isSignal: true,
      title: `The domain closely resembles ${best.brand}`,
      explanation:
        `"${domain}" is a small edit away from "${best.brand}". Impersonating a known brand is one of the most common phishing patterns.`,
      recommendedAction: `If you intended to reach ${best.brand}, navigate to it by typing the address yourself or using a bookmark.`,
    });
  }

  const isShortener = URL_SHORTENERS.has(domain);
  if (isShortener) {
    signals.push({
      id: "url.shortener",
      severity: "low",
      isSignal: true,
      title: "The link is shortened, so the real destination is hidden",
      explanation: "Short links redirect somewhere else, which prevents you from judging the destination before opening it.",
      recommendedAction: "Expand the link first, or skip it entirely if you were not expecting it.",
    });
  }

  const tld = domain.split(".").pop() ?? "";
  if (HIGH_RISK_TLDS.has(tld)) {
    signals.push({
      id: "url.tld",
      severity: "low",
      isSignal: true,
      title: `The .${tld} top-level domain is frequently used in abuse`,
      explanation:
        "Domains are cheap and disposable in these namespaces. This is a population-level observation, not a judgement about this specific site.",
      recommendedAction: "Do not treat this alone as proof of abuse, but raise your care when the site also asks for credentials or payment.",
    });
  }

  const subdomainDepth = isIpHost ? 0 : domain.split(".").length - 2;
  if (subdomainDepth >= 4 && !isIpHost) {
    signals.push({
      id: "url.subdomain_depth",
      severity: "low",
      isSignal: true,
      title: "The hostname uses an unusually long chain of subdomains",
      explanation: "Deep subdomains push the real domain out of view, especially on mobile screens.",
      recommendedAction: "Read the last two labels before the public suffix; that is the site you are actually on.",
    });
  }

  for (const [key] of url.searchParams) {
    if (REDIRECT_PARAMS.includes(key.toLowerCase())) {
      signals.push({
        id: "url.redirect_param",
        severity: "medium",
        isSignal: true,
        title: `The link carries a "${key}" parameter`,
      explanation: "Redirect parameters are used to bounce you to a different site after you click, hiding the real destination behind a trusted-looking link.",
        recommendedAction: "Expand the link and confirm where the parameter sends you before continuing.",
      });
      break;
    }
  }

  const nonStandardPort = url.port !== "" && !["80", "443"].includes(url.port);
  if (nonStandardPort) {
    signals.push({
      id: "url.port",
      severity: "info",
      isSignal: false,
      title: `The link uses a non-standard port (:${url.port})`,
      explanation: "Unusual ports are normal for developer and self-hosted services and are not suspicious by themselves.",
      recommendedAction: "No action needed unless you did not expect a non-standard port.",
    });
  }

  if (url.protocol === "http:") {
    signals.push({
      id: "url.insecure",
      severity: "medium",
      isSignal: true,
      title: "The link is plain HTTP, so it is not encrypted",
      explanation:
        "Anything you type on this connection can be read or modified in transit, and a site that needs a password should not serve it over HTTP.",
      recommendedAction: "Do not enter passwords, card details or personal information over an HTTP link.",
    });
  }

  return { signals, domain, isIpHost, isShortener, punycode, subdomainDepth };
}
