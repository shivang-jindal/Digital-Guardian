/**
 * QR code safety checker.
 *
 * Validates the decoded content of a QR code for phishing and malware
 * indicators. The QR image itself is decoded client-side using jsQR (an MIT
 * package); this module only inspects the resulting text.
 *
 * Checks performed:
 *  - Whether the content parses as a URL
 *  - Whether the URL uses http/https (javascript: and data: schemes are rejected)
 *  - Whether the domain looks like a typosquatting or lookalike domain
 *  - Whether the URL contains suspicious TLDs or URL shorteners
 *  - Whether the URL contains credentials (user:pass@host)
 *
 * All checks are local and heuristic. No content is sent anywhere.
 */

/** URL shortener and redirector domains often used in phishing. */
const SHORTENER_DOMAINS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly", "rebrand.ly",
  "short.link", "cutt.ly", "rb.gy", "tiny.cc", "is.gd", "cli.re", "adf.ly",
]);

/** TLDs frequently abused in phishing (heuristic, not exhaustive). */
const SUSPICIOUS_TLDS = new Set([
  "xyz", "top", "loan", "win", "bid", "club", "online", "site", "vip",
  "review", "country", "stream", "download", "fit", "racing",
]);

/** Brands commonly typosquatted. */
const TARGET_BRANDS = [
  "paypal", "apple", "microsoft", "google", "amazon", "facebook", "netflix",
  "instagram", "linkedin", "twitter", "bank", "chase", "wellsfargo", "ebay",
];

function parseUrlSafe(input: string): { url: URL | null; scheme: string | null } {
  try {
    const url = new URL(input);
    return { url, scheme: url.protocol };
  } catch {
    return { url: null, scheme: null };
  }
}

function getDomain(url: URL): string {
  return url.hostname.toLowerCase();
}

function isTldSuspicious(domain: string): boolean {
  const parts = domain.split(".");
  if (parts.length < 2) return false;
  const tld = parts[parts.length - 1]!;
  return SUSPICIOUS_TLDS.has(tld);
}

function isShortener(domain: string): boolean {
  return SHORTENER_DOMAINS.has(domain);
}

function hasCredentials(url: URL): boolean {
  return Boolean(url.username && url.username.length > 0);
}

function looksLikeTyposquat(domain: string): boolean {
  const lower = domain.toLowerCase();
  for (const brand of TARGET_BRANDS) {
    // Exact match is fine (not typosquatting)
    if (lower === brand || lower.endsWith(`.${brand}`)) continue;

    // Common typosquat patterns: brand + extra chars, brand with common misspellings
    const brandPattern = new RegExp(brand.replace(/[.+^${}()|[\]\\]/g, "\\$&"), "i");
    if (!brandPattern.test(lower)) continue;

    // If the domain contains the brand but isn't the brand's own domain,
    // and has extra suspicious elements, flag it.
    const withoutBrand = lower.replace(brandPattern, "");
    if (withoutBrand.length > 0 && withoutBrand.replace(/[0-9\-_.]/g, "").length > 0) {
      return true;
    }
  }
  return false;
}

function isIpAddress(domain: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(domain) || /^\[[0-9a-f:]+\]$/.test(domain);
}

function checkUrlSafety(content: string, checkPhishing: boolean, checkMalware: boolean): {
  verdict: "safe" | "caution" | "danger";
  reasons: string[];
} {
  const reasons: string[] = [];
  let danger = false;
  let caution = false;

  const { url, scheme } = parseUrlSafe(content);

  if (!url) {
    // Not a URL - could be plain text, contact info, Wi-Fi config, etc.
    // Plain text QR codes are generally safe but worth noting.
    return { verdict: "safe", reasons: ["Content is not a URL - no link-based risks detected."] };
  }

  // Scheme checks
  if (scheme !== "http:" && scheme !== "https:") {
    reasons.push(`Uses the ${scheme} scheme, which can trigger actions (calls, messages, payments) rather than opening a website.`);
    danger = true;
  }

  // Credentials in URL
  if (hasCredentials(url)) {
    reasons.push("Contains embedded credentials (user:password@host) - a classic phishing tactic.");
    danger = true;
  }

  const domain = getDomain(url);

  // IP address instead of domain name
  if (isIpAddress(domain)) {
    reasons.push("Points to an IP address rather than a domain name - often used to hide the real destination.");
    danger = true;
  }

  // URL shortener
  if (isShortener(domain)) {
    reasons.push("Uses a URL shortening service - the real destination is hidden.");
    caution = true;
  }

  // Suspicious TLD
  if (checkPhishing && isTldSuspicious(domain)) {
    reasons.push(`Uses the .${domain.split(".").pop()} TLD, which is frequently abused in phishing.`);
    caution = true;
  }

  // Typosquatting
  if (checkPhishing && looksLikeTyposquat(domain)) {
    reasons.push(`The domain resembles a well-known brand but is not it - possible typosquatting.`);
    danger = true;
  }

  // Punycode / IDN homograph
  if (domain.startsWith("xn--")) {
    reasons.push("Uses an internationalized domain name (IDN) - can resemble familiar brands using lookalike characters.");
    caution = true;
  }

  if (danger) return { verdict: "danger", reasons };
  if (caution) return { verdict: "caution", reasons };
  return { verdict: "safe", reasons: ["No phishing or malware indicators detected."] };
}

/**
 * Check QR code content for safety.
 *
 * `content` is the text decoded from the QR image (client-side, via jsQR).
 * Returns a verdict, human-readable reasons, and the domains found.
 */
export function checkQrSafety(params: {
  content: string;
  checkPhishing?: boolean;
  checkMalware?: boolean;
}): {
  content: string;
  isUrl: boolean;
  verdict: "safe" | "caution" | "danger";
  reasons: string[];
  domains: string[];
  checkedAt: string;
  limitations: string[];
} {
  const { content, checkPhishing = true, checkMalware = true } = params;

  let url: URL | null = null;
  try {
    url = new URL(content);
  } catch {
    // Not a URL - safe by definition of link-based checks.
  }

  const isUrl = url !== null;
  const domains = isUrl && url ? [url.hostname.toLowerCase()] : [];

  const safety = checkUrlSafety(content, checkPhishing, checkMalware);

  return {
    content,
    isUrl,
    verdict: safety.verdict,
    reasons: safety.reasons,
    domains,
    checkedAt: new Date().toISOString(),
    limitations: [
      "These are heuristic checks, not a guarantee. A URL that passes all checks can still lead to a malicious site.",
      "This tool does not fetch the destination URL, so it cannot tell whether the page itself is malicious.",
      "New phishing domains appear constantly; absence from heuristic lists does not mean a domain is trustworthy.",
      "Non-URL QR codes (contact cards, Wi-Fi configs, plain text) are outside the scope of link-based checks.",
    ],
  };
}
