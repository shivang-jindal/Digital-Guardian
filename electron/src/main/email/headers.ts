/**
 * Email header analysis.
 *
 * -----------------------------------------------------------------------
 * WHY HEADERS ARE THE MOST VALUABLE PART OF AN EMAIL
 *
 * The visible part of an email is entirely under the sender's control. Every
 * word of it can be written by a scammer. The headers are not: the receiving
 * mail server stamps the path a message took, and the authentication results
 * are produced by infrastructure the sender does not control.
 *
 * So a message claiming to be from a bank can say anything it likes, but if
 * SPF says `fail` and the `Received:` chain shows it entered from an unrelated
 * network, that is evidence rather than assertion.
 *
 * -----------------------------------------------------------------------
 * WHAT THIS DOES NOT CLAIM
 *
 * A `pass` is not proof of safety. SPF passes if the sending IP is authorised -
 * which is true for a compromised account at a real provider, the most common
 * way phishing succeeds against businesses. Passing checks raise confidence in
 * *who* sent it, not in *what it says*.
 */

export type AuthVerdict = "pass" | "fail" | "softfail" | "neutral" | "none" | "tlderror" | "unknown";

export interface AuthenticationResult {
  /** "spf", "dkim", "dmarc" */
  mechanism: "spf" | "dkim" | "dmarc";
  verdict: AuthVerdict;
  /** The full field, so the user can check our reading. */
  raw: string;
  /** Plain-language meaning. */
  meaning: string;
}

export interface HeaderAnalysis {
  from: string;
  fromDisplayName: string;
  fromAddress: string;
  /** Private reply address, when set. A classic mismatch signal. */
  replyTo: string | null;
  returnPath: string | null;
  to: string;
  subject: string;
  date: string;
  messageId: string;
  authentication: AuthenticationResult[];
  /** Received hops, newest first. */
  received: string[];
  /**
   * Whether the visible sender name claims an organisation the address does not
   * belong to. "PayPal Support <help@paypa1-support.ru>".
   */
  displayNameImpersonation: boolean;
  /** The brand the display name appears to claim, when it does. */
  claimedBrand: string | null;
  /**
   * Sent from a free mailbox while claiming to be an organisation.
   *
   * Real for consumer brands that run on free providers, so brand exemption is
   * applied before this is set.
   */
  freeProviderSuspicious: boolean;
  /** Return-Path and From disagree. Often legitimate, worth showing. */
  returnPathMismatch: boolean;
  /**
   * Originating IP, when it could be extracted.
   *
   * Reported so a user can reverse-look-up it themselves. This does not geolocate
   * anyone: knowing a sender's IP is useful for reporting abuse, and useless for
   * tracking an individual, because mail servers are shared infrastructure.
   */
  originatingIp: string | null;
  headers: Record<string, string>;
}

/**
 * Brands that get impersonated in consumer phishing, and the words that
 * indicate a message is claiming to be them.
 *
 * Multi-word entries are matched as phrases. Entries are matched on WORD
 * boundaries in the display name and subject, never as bare substrings: an
 * earlier version matched "ee" inside "example", and flagged a newsletter from
 * "Example News" as impersonating EE. Short tokens are the whole problem, so
 * every entry here is either multi-character and distinctive or a phrase.
 */
const IMPERSONATED_BRANDS: Record<string, string[]> = {
  paypal: ["paypal"],
  apple: ["apple", "icloud", "itunes"],
  amazon: ["amazon", "aws"],
  microsoft: ["microsoft", "outlook", "office 365", "onedrive"],
  netflix: ["netflix"],
  facebook: ["facebook"],
  instagram: ["instagram"],
  whatsapp: ["whatsapp"],
  bank: ["bank", "banking", "santander", "barclays", "hsbc", "lloyds", "natwest", "monzo", "revolut"],
  delivery: ["royal mail", "usps", "fedex", "dhl", "ups"],
  government: ["hmrc", "irs", "dvla", "passport office", "visa application"],
  energy: ["british gas", "national grid", "eon"],
  telecoms: ["vodafone", "telefonica", "three mobile"],
};

/**
 * Whether free text claims to be about a brand.
 *
 * Word-boundary matching, so "News" does not contain "ee" and "Care" does not
 * contain "revolut". Returns the brand, or null.
 */
function claimedBrandIn(text: string): string | null {
  const lower = text.toLowerCase();

  for (const [brand, words] of Object.entries(IMPERSONATED_BRANDS)) {
    for (const word of words) {
      // Escape, then require a boundary on both sides.
      const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const pattern = new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, "i");
      if (pattern.test(lower)) return brand;
    }
  }
  return null;
}

/**
 * Whether a domain belongs to a brand.
 *
 * Compared label by label, so "email.apple.com" and "apple.com" are both
 * Apple's, while "paypa1-support.ru" is not PayPal's. Matching the whole
 * domain as a string gets this wrong in both directions.
 */
function domainBelongsToBrand(domain: string, brand: string): boolean {
  const labels = domain.toLowerCase().split(".").filter(Boolean);
  const owned = new Set(IMPERSONATED_BRANDS[brand] ?? []);

  return labels.some((label) => {
    // "apple" and "icloud" are labels in their own right.
    if (owned.has(label)) return true;
    // "outlook.com" is claimed by the word "outlook".
    if (label.length >= 5 && [...owned].some((word) => word.length >= 5 && word === label)) return true;
    return false;
  });
}

/** Free mailbox providers. A bank will not email you from one. */
const FREE_PROVIDERS = new Set([
  "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com",
  "hotmail.co.uk", "outlook.com", "live.com", "msn.com", "aol.com",
  "icloud.com", "me.com", "mac.com", "protonmail.com", "proton.me",
  "gmx.com", "gmx.de", "mail.com", "yandex.com", "qq.com", "163.com",
  "zoho.com", "fastmail.com", "tutanota.com", "gmail.co.uk", "web.de",
]);

/** Consumer brands that genuinely send from free providers, so exempt. */
const FREE_PROVIDER_EXEMPT_BRANDS = new Set(["icloud", "apple", "protonmail", "proton", "gmx"]);

function domainOf(address: string): string {
  const at = address.lastIndexOf("@");
  if (at === -1) return "";
  return address.slice(at + 1).toLowerCase().trim().replace(/^.*@/, "");
}

/**
 * Pull the domain out of a possibly-mangled address field.
 *
 * Handles the shapes that actually appear:
 *   `"Name" <a@b.com>`
 *   `Name <a@b.com>`
 *   `a@b.com`
 *   `<a@b.com>`
 *   `a@b.com (Name)`
 *   `"Weird <name" <a@b.com>`
 */
export function extractAddress(raw: string): { name: string; address: string } {
  const value = raw.trim();

  const angle = value.match(/^(.*?)<([^>]+)>\s*$/);
  if (angle) {
    const name = (angle[1] ?? "").trim().replace(/^"|"$/g, "").trim();
    return { name, address: (angle[2] ?? "").trim().toLowerCase() };
  }

  const bare = value.match(/[^\s<>()[\],;:"]+@[^\s<>()[\],;:"]+/);
  if (bare?.[0]) {
    return { name: "", address: bare[0].toLowerCase() };
  }

  return { name: "", address: "" };
}

/** Split a raw header block into name/value pairs, unfolded. */
export function parseHeaders(raw: string): { headers: Map<string, string>; body: string } {
  const headers = new Map<string, string>();
  const lines = raw.split(/\r?\n/);

  let i = 0;
  for (; i < lines.length; i++) {
    const line = lines[i] ?? "";

    // Blank line: headers end here.
    if (line.trim() === "") break;

    // A line with no colon before the body starts is the body itself.
    const colon = line.indexOf(":");
    if (colon === -1) break;

    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();

    // RFC 5322 folding: a continuation line begins with whitespace.
    while (i + 1 < lines.length && /^[ \t]/.test(lines[i + 1] ?? "")) {
      i++;
      headers.set(name, `${headers.get(name) ?? value} ${(lines[i] ?? "").trim()}`.trim());
      continue;
    }

    if (!headers.has(name)) headers.set(name, value);
  }

  const body = lines.slice(i).join("\n");
  return { headers, body };
}

/**
 * Read SPF/DKIM/DMARC out of Authentication-Results.
 *
 * These arrive in a freeform field like:
 *   `mx.google.com; spf=fail (domain of x does not designate y) smtp.mailfrom=z; dkim=none`
 */
export function parseAuthenticationResults(raw: string): AuthenticationResult[] {
  const results: AuthenticationResult[] = [];
  const lower = raw.toLowerCase();

  const grab = (mechanism: "spf" | "dkim" | "dmarc"): AuthVerdict | null => {
    const match = lower.match(new RegExp(`\\b${mechanism}=([a-z]+)`));
    if (!match?.[1]) return null;

    const value = match[1] as AuthVerdict;
    const known: AuthVerdict[] = ["pass", "fail", "softfail", "neutral", "none", "tlderror"];
    return known.includes(value) ? value : "unknown";
  };

  const spf = grab("spf");
  if (spf) {
    results.push({
      mechanism: "spf",
      verdict: spf,
      raw,
      meaning:
        spf === "pass"
          ? "The sending server is authorised to send for this domain. That says who sent it, not what it says."
          : spf === "fail"
            ? "The sending server is NOT authorised to send for this domain. This message was not sent through the real organisation's mail servers."
            : spf === "softfail"
              ? "The sending server is not authorised, but the domain's policy allows it. Often a sign of a misconfigured or forged sender."
              : spf === "neutral"
                ? "The domain explicitly does not authorise anyone to send for it."
                : `SPF returned "${spf}", which is not a standard result.`,
    });
  }

  const dkim = grab("dkim");
  if (dkim) {
    results.push({
      mechanism: "dkim",
      verdict: dkim,
      raw,
      meaning:
        dkim === "pass"
          ? "The message carries a cryptographic signature from this domain that checks out. Content has not been altered in transit."
          : dkim === "fail"
            ? "The signature does not verify. The content was changed after sending, or the signature is forged."
            : dkim === "none"
              ? "The message is not signed. Many legitimate senders do not sign, but phishing often does not either."
              : `DKIM returned "${dkim}".`,
    });
  }

  const dmarc = grab("dmarc");
  if (dmarc) {
    results.push({
      mechanism: "dmarc",
      verdict: dmarc,
      raw,
      meaning:
        dmarc === "pass"
          ? "The message aligns with the domain's DMARC policy: it came from, and was signed by, that exact domain."
          : dmarc === "fail"
            ? "The message FAILED the domain's own DMARC policy. The receiving server considers this sender unauthorised. This is the strongest single signal that an email is spoofed."
            : dmarc === "none"
              ? "No DMARC policy covers this domain, so nothing was checked."
              : `DMARC returned "${dmarc}".`,
    });
  }

  return results;
}

/** Extract the originating IP from the oldest Received hop. */
export function originatingIp(received: string[]): string | null {
  // Oldest hop is last. Its IP is the one closest to the sender.
  for (const hop of [...received].reverse()) {
    const match = hop.match(/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/);
    if (match?.[1]) return match[1];
  }
  return null;
}

export function analyseHeaders(raw: string): HeaderAnalysis {
  const { headers } = parseHeaders(raw);

  const get = (name: string): string => headers.get(name) ?? headers.get(name.toLowerCase()) ?? "";

  const fromRaw = get("From");
  const from = extractAddress(fromRaw);
  const replyToRaw = get("Reply-To");
  const replyTo = replyToRaw ? extractAddress(replyToRaw).address : null;
  const returnPathRaw = get("Return-Path");
  const returnPath = returnPathRaw ? extractAddress(returnPathRaw).address : null;

  const subject = get("Subject");
  const displayName = from.name;
  const fromDomain = domainOf(from.address);

  // A brand claim comes from the display name or the subject. The sending domain
  // is deliberately NOT scanned for brand words: every domain contains
  // something, and "example-newsletter.com" would match almost anything.
  const claimedBrand = claimedBrandIn(`${displayName} ${subject}`);

  // The claim is an impersonation only if the sending domain is not the
  // brand's. A real email from apple.com saying "Apple" is not impersonation.
  let impersonation = false;
  if (claimedBrand && fromDomain) {
    impersonation = !domainBelongsToBrand(fromDomain, claimedBrand);
  }

  // Free-provider senders are only suspicious when claiming to be an
  // organisation. A consumer brand that legitimately runs on a free mailbox is
  // exempt, because flagging iCloud mail from Apple would be pure noise.
  const fromFreeProvider = FREE_PROVIDERS.has(fromDomain);
  const brandAllowsFreeProvider =
    claimedBrand !== null && FREE_PROVIDER_EXEMPT_BRANDS.has(claimedBrand);
  const freeProviderSuspicious = fromFreeProvider && claimedBrand !== null && !brandAllowsFreeProvider;

  const authRaw = get("Authentication-Results") || get("Received-SPF") || "";
  const authentication = authRaw ? parseAuthenticationResults(authRaw) : [];

  const received = headers
    .get("Received")
    ? splitReceived(headers.get("Received")!)
    : [];

  return {
    from: fromRaw,
    fromDisplayName: displayName,
    fromAddress: from.address,
    replyTo,
    returnPath,
    to: get("To"),
    subject,
    date: get("Date"),
    messageId: get("Message-ID"),
    authentication,
    received,
    displayNameImpersonation: impersonation,
    claimedBrand: impersonation ? claimedBrand : null,
    /** A bank email from a free mailbox is worth surfacing even if the domain is unrelated. */
    freeProviderSuspicious,
    returnPathMismatch: returnPath !== null && from.address !== "" && returnPath !== from.address,
    originatingIp: originatingIp(received),
    headers: Object.fromEntries(headers),
  };
}

/**
 * Split a multi-hop Received field into separate hops.
 *
 * The field arrives as one logical header folded across many lines, newest hop
 * first. Each hop begins after a semicolon that follows a date.
 */
function splitReceived(field: string): string[] {
  return field
    .split(/;\s*(?=\w{3},?\s)/)
    .map((hop) => hop.trim())
    .filter(Boolean);
}

export { FREE_PROVIDERS, IMPERSONATED_BRANDS, domainOf };