/**
 * The protection engine: given a page, what is tracking you, and what can be
 * removed.
 *
 * Two distinct jobs, deliberately separated because they have very different
 * limits:
 *
 *   1. **Inventory** - every third-party request the page makes, classified.
 *      This always works, even when nothing is blocked, and it is the more
 *      useful half: knowing a page loads 14 trackers is informative whether or
 *      not you blocked them.
 *
 *   2. **Stripping** - remove the blocked subresources from the HTML so the
 *      page renders without them.
 *
 * -----------------------------------------------------------------------
 * WHAT THIS DOES NOT DO
 *
 * It does not hide the gaps where an ad used to be, because that needs a live
 * DOM and scriptlet injection. Removing an ad often leaves a visible hole.
 * Every report says so.
 */

import { FilterSet, matchUrl, sameSite, type CompiledFilter } from "./filterList.js";
import { NEVER_BLOCK, SEED_INFO } from "./seedList.js";
import type {
  ProtectionCategory as FilterCategory,
  ProtectionReport,
  ResourceRequest,
} from "@nalorel/shared";

export type { ProtectionReport, ResourceRequest, FilterCategory };

const ATTR_PATTERNS: ReadonlyArray<readonly [RegExp, ResourceRequest["kind"]]> = [
  [/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "script"],
  [/<img\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "image"],
  [/<img\b[^>]*\bsrcset\s*=\s*["']([^"']+)["'][^>]*>/gi, "image"],
  [/<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>/gi, "stylesheet"],
  [/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "frame"],
  [/<source\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "other"],
  [/<embed\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "other"],
  [/<video\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "other"],
  [/<audio\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi, "other"],
];

function resolve(base: string, reference: string): string | null {
  const trimmed = reference.trim();
  if (!trimmed) return null;
  // Inline data URIs and javascript: are not requests.
  if (/^(data:|javascript:|blob:|about:|mailto:|tel:)/i.test(trimmed)) return null;

  try {
    return new URL(trimmed, base).href;
  } catch {
    return null;
  }
}

function categoryForHost(host: string): { category: FilterCategory; why: string } | null {
  const lower = host.toLowerCase();
  for (const info of SEED_INFO) {
    if (lower === info.pattern || lower.endsWith(`.${info.pattern}`)) {
      return { category: info.category, why: info.why };
    }
  }
  return null;
}

/**
 * Inspect a document and decide what to remove.
 */
export function analyzePage(
  html: string,
  pageUrl: string,
  filters: FilterSet,
): ProtectionReport {
  const limitations: string[] = [
    "Ads and trackers are removed, but the space they occupied is not hidden. Pages may look incomplete.",
  ];

  if (filters.stats.unsupported > 0) {
    limitations.push(
      `${filters.stats.unsupported.toLocaleString()} cosmetic or unsupported rules in the loaded lists were skipped. ` +
        "These hide elements rather than block requests, and need a live page to apply.",
    );
  }

  let pageHost: string;
  try {
    pageHost = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    return {
      pageUrl,
      pageHost: "",
      requests: [],
      blockedCount: 0,
      trackerCount: 0,
      thirdParties: [],
      trackersPresent: false,
      limitations,
    };
  }

  const seen = new Set<string>();
  const requests: ResourceRequest[] = [];

  for (const [pattern, kind] of ATTR_PATTERNS) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(html)) !== null) {
      const reference = match[1];
      if (!reference) continue;

      const absolute = resolve(pageUrl, reference);
      if (!absolute) continue;
      if (seen.has(absolute)) continue;
      seen.add(absolute);

      let host: string;
      try {
        host = new URL(absolute).hostname.toLowerCase();
      } catch {
        continue;
      }

      const thirdParty = !sameSite(host, pageHost);

      // The floor: a CDN is never blocked, whatever a list says.
      if (NEVER_BLOCK.has(host)) {
        requests.push({
          url: absolute,
          host,
          kind,
          blocked: false,
          category: null,
          reason: "Content CDN - never blocked",
          thirdParty,
        });
        continue;
      }

      let blocked = false;
      let category: FilterCategory | null = null;
      let reason: string | null = null;

      if (thirdParty) {
        const verdict = matchUrl(filters, absolute, pageHost);
        // The built-in list carries an accurate category per host. The parser
        // only guesses one from the rule's own text, so it is a fallback:
        // guessing "advertising" for a tag manager would hide it from the
        // tracker count entirely.
        const known = categoryForHost(host);

        if (verdict.blocked) {
          blocked = true;
          category = known?.category ?? verdict.rule?.category ?? "advertising";
          reason = known?.why ?? (verdict.rule?.hostSuffix ? `Matched filter ${verdict.rule.hostSuffix}` : "Matched filter list");
        } else if (verdict.exception) {
          reason = "Allowed by an exception rule";
        } else if (known) {
          // Seen and recognised, but no rule matched - almost always a
          // first-party use of a host we otherwise block.
          category = known.category;
          reason = `${known.why} - not blocked because it is first-party here`;
        }
      }

      requests.push({ url: absolute, host, kind, blocked, category, reason, thirdParty });
    }
  }

  const blocked = requests.filter((r) => r.blocked);
  const thirdParties = [...new Set(requests.filter((r) => r.thirdParty).map((r) => r.host))].sort();

  // Trackers present = recognised tracking hosts on the page, whether or not
  // a rule blocked them. Blocking is not the same as the page being clean.
  const trackersPresent = requests.some(
    (r) => r.thirdParty && (r.category === "analytics" || r.category === "fingerprinting" || r.category === "social"),
  );

  if (blocked.some((r) => r.kind === "script" || r.kind === "stylesheet")) {
    limitations.push(
      "A script or stylesheet was blocked. If the page looks broken, an allowlist rule for that host will fix it.",
    );
  }

  return {
    pageUrl,
    pageHost,
    requests,
    blockedCount: blocked.length,
    trackerCount: requests.filter(
      (r) => r.thirdParty && (r.category === "analytics" || r.category === "fingerprinting"),
    ).length,
    thirdParties,
    trackersPresent,
    limitations,
  };
}

/**
 * Remove blocked subresources from a document.
 *
 * Elements are replaced with an HTML comment rather than deleted outright, so
 * the page's own text stays readable and a human looking at the source can see
 * that something was removed and why.
 */
export function stripBlocked(html: string, report: ProtectionReport): string {
  const blockedUrls = new Set(report.requests.filter((r) => r.blocked).map((r) => r.url));
  if (blockedUrls.size === 0) return html;

  let output = html;

  for (const [pattern] of ATTR_PATTERNS) {
    output = output.replace(pattern, (full, reference: string) => {
      if (!reference) return full;
      const absolute = resolve(report.pageUrl, reference);
      if (!absolute || !blockedUrls.has(absolute)) return full;

      const request = report.requests.find((r) => r.url === absolute);
      const why = request?.reason ?? "blocked request";
      return `<!-- nalorel: blocked ${escapeComment(why)} -->`;
    });
  }

  return output;
}

function escapeComment(text: string): string {
  return text.replace(/--+/g, "-").replace(/[<>]/g, "");
}

/**
 * Hostnames to write into a hosts file.
 *
 * Only rules whose match is purely a hostname can be expressed in DNS. A rule
 * like `/banner/*` has no DNS equivalent, so it is excluded here even though the
 * in-app filter does apply it.
 */
export function hostnamesForSystemBlock(filters: FilterSet): { hosts: string[]; unrepresentable: number } {
  const hosts = new Set<string>();
  let unrepresentable = 0;

  for (const filter of filters.all()) {
    if (filter.isException) continue;
    if (filter.pathFragment) {
      unrepresentable++;
      continue;
    }
    if (filter.hostSuffix && !NEVER_BLOCK.has(filter.hostSuffix)) {
      hosts.add(filter.hostSuffix);
    }
  }

  return { hosts: [...hosts].sort(), unrepresentable };
}

export type { CompiledFilter };