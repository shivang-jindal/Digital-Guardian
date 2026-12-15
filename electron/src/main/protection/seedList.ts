/**
 * Digital Guardian's built-in filter list.
 *
 * -----------------------------------------------------------------------
 * WHY BUNDLE ANYTHING
 *
 * Two reasons. First, a blocklist that requires a network fetch before it does
 * anything is useless offline, and Digital Guardian works offline by design. Second, an
 * empty blocklist that silently does nothing looks identical to a working one
 * that is protecting you.
 *
 * It is small and conservative on purpose. Every entry here is a well-known
 * advertising or analytics host with no plausible role in serving the content
 * you asked for. Anything ambiguous is left out: a false positive that breaks a
 * page teaches people to distrust the blocker, which is worse than missing one
 * ad.
 *
 * Users can add EasyList and friends from Settings. Those lists are far larger
 * and are maintained by other people.
 */

import { FilterSet, type FilterCategory } from "./filterList.js";

export type { FilterCategory };

interface SeedRule {
  readonly pattern: string;
  readonly category: FilterCategory;
  readonly why: string;
}

/**
 * Hostnames only. Everything here is expressible in a hosts file too, which is
 * what makes the system-wide mode possible without a driver.
 */
const SEED_RULES: readonly SeedRule[] = [
  // --- Advertising exchanges and networks -------------------------------
  { pattern: "doubleclick.net", category: "advertising", why: "Ad exchange" },
  { pattern: "googlesyndication.com", category: "advertising", why: "Ad delivery" },
  { pattern: "googleadservices.com", category: "advertising", why: "Ad delivery" },
  { pattern: "adnxs.com", category: "advertising", why: "Ad exchange" },
  { pattern: "rubiconproject.com", category: "advertising", why: "Ad exchange" },
  { pattern: "pubmatic.com", category: "advertising", why: "Ad exchange" },
  { pattern: "openx.net", category: "advertising", why: "Ad exchange" },
  { pattern: "criteo.com", category: "advertising", why: "Ad exchange" },
  { pattern: "criteo.net", category: "advertising", why: "Ad exchange" },
  { pattern: "taboola.com", category: "advertising", why: "Content recommendation ads" },
  { pattern: "outbrain.com", category: "advertising", why: "Content recommendation ads" },
  { pattern: "sharethrough.com", category: "advertising", why: "Ad exchange" },
  { pattern: "casalemedia.com", category: "advertising", why: "Ad exchange" },

  // --- Analytics ---------------------------------------------------------
  { pattern: "google-analytics.com", category: "analytics", why: "Usage analytics" },
  { pattern: "analytics.google.com", category: "analytics", why: "Usage analytics" },
  { pattern: "googletagmanager.com", category: "analytics", why: "Tag manager" },
  { pattern: "scorecardresearch.com", category: "analytics", why: "Audience measurement" },
  { pattern: "quantserve.com", category: "analytics", why: "Audience measurement" },
  { pattern: "quantcast.com", category: "analytics", why: "Audience measurement" },
  { pattern: "hotjar.com", category: "analytics", why: "Session recording" },
  { pattern: "hotjar.io", category: "analytics", why: "Session recording" },
  { pattern: "mouseflow.com", category: "analytics", why: "Session recording" },
  { pattern: "fullstory.com", category: "analytics", why: "Session recording" },
  { pattern: "mixpanel.com", category: "analytics", why: "Product analytics" },
  { pattern: "segment.io", category: "analytics", why: "Data collection" },
  { pattern: "segment.com", category: "analytics", why: "Data collection" },
  { pattern: "amplitude.com", category: "analytics", why: "Product analytics" },
  { pattern: "heap.io", category: "analytics", why: "Product analytics" },
  { pattern: "chartbeat.com", category: "analytics", why: "Engagement tracking" },
  { pattern: "newrelic.com", category: "analytics", why: "Performance tracking" },

  // --- Social trackers and pixels ---------------------------------------
  { pattern: "connect.facebook.net", category: "social", why: "Facebook tracking pixel" },
  { pattern: "facebook.com", category: "social", why: "Facebook tracking pixel" },
  { pattern: "analytics.tiktok.com", category: "social", why: "TikTok tracking pixel" },
  { pattern: "ads-twitter.com", category: "social", why: "X tracking pixel" },
  { pattern: "twitter.com", category: "social", why: "X tracking pixel" },
  { pattern: "linkedin.com", category: "social", why: "LinkedIn tracking" },
  { pattern: "ads.linkedin.com", category: "social", why: "LinkedIn tracking" },
  { pattern: "snapchat.com", category: "social", why: "Snapchat tracking" },
  { pattern: "pinterest.com", category: "social", why: "Pinterest tracking" },
  { pattern: "reddit.com", category: "social", why: "Reddit tracking" },

  // --- Fingerprinting ---------------------------------------------------
  { pattern: "fingerprintjs.com", category: "fingerprinting", why: "Browser fingerprinting" },
  { pattern: "fpjs.io", category: "fingerprinting", why: "Browser fingerprinting" },
  { pattern: "maxmind.com", category: "fingerprinting", why: "Device fingerprinting" },

  // --- Cryptomining -----------------------------------------------------
  { pattern: "coinhive.com", category: "cryptomining", why: "Browser crypto mining" },
  { pattern: "coin-hive.com", category: "cryptomining", why: "Browser crypto mining" },
  { pattern: "cryptoloot.pro", category: "cryptomining", why: "Browser crypto mining" },
  { pattern: "webminepool.com", category: "cryptomining", why: "Browser crypto mining" },

  // --- Cookie consent banners -------------------------------------------
  { pattern: "cookielaw.org", category: "cookie-consent", why: "Cookie banner CDN" },
  { pattern: "cookiebot.com", category: "cookie-consent", why: "Cookie banner CDN" },
  { pattern: "onetrust.com", category: "cookie-consent", why: "Cookie banner CDN" },
  { pattern: "quantcdn.mgr.consensu.org", category: "cookie-consent", why: "Cookie banner CDN" },
];

/**
 * Hosts that must never be blocked, whatever a list says.
 *
 * Content delivery networks are the classic false positive: blocking one does
 * not remove an ad, it breaks the article you were reading. This list is the
 * floor under any imported filter list, and it is checked first.
 */
export const NEVER_BLOCK: ReadonlySet<string> = new Set([
  "cdnjs.cloudflare.com",
  "unpkg.com",
  "jsdelivr.net",
  "fonts.googleapis.com",
  "fonts.gstatic.com",
  "ajax.googleapis.com",
  "ajax.cloudflare.com",
  "stackpathdns.com",
  "cloudflare.com",
  "akamaized.net",
  "akamaitechnologies.com",
  "azureedge.net",
  "windows.net",
  "github.com",
  "githubusercontent.com",
  "wikimedia.org",
  "wikipedia.org",
  "gstatic.com",
  "apple.com",
  "microsoft.com",
]);

/** Description of a blocked request, for the report shown to the user. */
export interface SeedRuleInfo {
  readonly pattern: string;
  readonly category: FilterCategory;
  readonly why: string;
}

export const SEED_INFO: readonly SeedRuleInfo[] = SEED_RULES.map((r) => ({
  pattern: r.pattern,
  category: r.category,
  why: r.why,
}));

/**
 * Build the built-in filter set.
 *
 * Emitted in Adblock Plus syntax rather than as compiled objects directly, so
 * the seed list and an imported list go through exactly the same parser. A
 * separate code path for "our own" rules would eventually drift from the real
 * one, and the bug would only show up for rules nobody was looking at.
 */
export function buildSeedFilters(): FilterSet {
  const lines = [
    "! Digital Guardian built-in filter list",
    "! Small and conservative. Add EasyList from Settings for broader coverage.",
    "[Adblock Plus 2.0]",
    ...SEED_RULES.map((r) => `||${r.pattern}^$third-party,domain=`),
  ];
  return FilterSet.parse(lines.join("\n"));
}

/**
 * Every hostname in the seed list.
 *
 * This is the set a hosts file can express. Path-based rules from an imported
 * list cannot be represented in DNS, so they are excluded - and the count is
 * reported, so the number of blocked items does not silently understate what
 * the in-app filter does.
 */
export function seedHostnames(): string[] {
  return SEED_RULES.map((r) => r.pattern);
}