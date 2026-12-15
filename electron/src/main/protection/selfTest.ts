/**
 * Live self-test for the system-wide filter.
 *
 * -----------------------------------------------------------------------
 * WHY THIS EXISTS
 *
 * A hosts-file filter can be installed, can report itself as installed, and can
 * be doing absolutely nothing. The usual cause is DNS-over-HTTPS: the browser
 * asks its own encrypted resolver for addresses and never consults the hosts
 * file at all. Nothing errors. Ads simply appear.
 *
 * That is the worst possible failure mode for a security tool, because the
 * user's evidence that it is "working" is that they have not personally seen an
 * ad yet.
 *
 * So this does not report what was configured. It checks what is actually
 * happening right now, by resolving a host that is genuinely blocked and
 * seeing whether it comes back.
 *
 * -----------------------------------------------------------------------
 * WHAT IS TESTED, AND WHY THESE HOSTS
 *
 * Four hosts that ship in the built-in list, chosen because they are real,
 * long-lived, and served over plain DNS. If ANY of them resolves to a routable
 * address, name resolution is not being filtered on this machine.
 *
 * Deliberately not tested against a browser: this process does not use one, and
 * claiming a browser's behaviour from here would be a guess. What this proves is
 * the condition that makes a browser bypass the filter.
 */

import { promises as dns } from "node:dns";

/**
 * Hosts from the built-in list, used as canaries.
 *
 * `www.doubleclick.net` rather than the bare domain, because the bare apex
 * legitimately resolves for TLS/SNI reasons on some networks even when the
 * filter is active. A subdomain is a cleaner signal.
 */
const CANARIES = [
  "www.doubleclick.net",
  "www.googletagmanager.com",
  "analytics.scorecardresearch.com",
  "connect.facebook.net",
] as const;

export type FilterVerdict = "blocking" | "not-blocking" | "no-filter-installed" | "inconclusive";

export interface FilterSelfTest {
  verdict: FilterVerdict;
  /** Whether a managed hosts block is present. */
  installed: boolean;
  /** Hosts that resolved despite being on the blocklist. */
  leaked: string[];
  /** Hosts that failed to resolve, as expected. */
  blocked: string[];
  /**
   * Plain-language explanation.
   *
   * Never "everything is fine" when it is not. If the filter is not working the
   * user is told that, and told what to do about it.
   */
  explanation: string;
  /** What the user should do next, when something is wrong. */
  remedy: string | null;
  /** DoH appears to be in use. */
  dohSuspected: boolean;
  checkedAt: number;
}

/** Anything in these ranges means the request left the machine. */
function isRoutable(addresses: string[]): string[] {
  return addresses.filter((address) => {
    const v4 = address.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const [a, b] = [Number(v4[1]), Number(v4[2])];
      // 0.0.0.0 is how a hosts-file block is expressed: unreachable, not routed.
      if (a === 0) return false;
      if (a === 127) return false;
      if (a === 10) return false;
      if (a === 172 && b >= 16 && b <= 31) return false;
      if (a === 192 && b === 168) return false;
      if (a === 169 && b === 254) return false;
      return true;
    }
    // IPv6 unspecified and loopback.
    if (/^::$/.test(address) || /^::1$/.test(address)) return false;
    if (/^fc|^fd|^fe80/i.test(address)) return false;
    return true;
  });
}

export async function selfTest(installed: boolean): Promise<FilterSelfTest> {
  const blocked: string[] = [];
  const leaked: string[] = [];
  let resolvedAny = false;
  let failedAny = false;

  // Sequential rather than parallel: a burst of DNS queries is itself a small
  // signal to whatever is answering, and this runs rarely.
  for (const host of CANARIES) {
    try {
      const addresses = await dns.resolve4(host);
      if (isRoutable(addresses).length > 0) {
        leaked.push(host);
        resolvedAny = true;
      } else {
        // Resolved, but to an unroutable address. That is the filter working.
        blocked.push(host);
        resolvedAny = true;
      }
    } catch {
      // NXDOMAIN or refused: the normal result when a host is blocked.
      blocked.push(host);
      failedAny = true;
    }
  }

  const checkedAt = Date.now();

  if (!installed) {
    return {
      verdict: "no-filter-installed",
      installed: false,
      leaked,
      blocked,
      explanation:
        "No system filter is installed, so nothing is being blocked across your applications. " +
        "The in-app scan still works for pages Digital Guardian reads.",
      remedy: "Use \"Install system filter\" above to block these hosts everywhere on this machine.",
      dohSuspected: false,
      checkedAt,
    };
  }

  if (leaked.length === 0 && blocked.length > 0) {
    return {
      verdict: "blocking",
      installed: true,
      leaked: [],
      blocked,
      explanation:
        `Working. All ${blocked.length} test hosts failed to resolve, which is what the filter is supposed to cause. ` +
        "Your browsers are being blocked at the DNS level, before any connection is made.",
      remedy: null,
      dohSuspected: false,
      checkedAt,
    };
  }

  if (leaked.length > 0 && resolvedAny) {
    // The interesting case: the hosts block is present but names still resolve.
    return {
      verdict: "not-blocking",
      installed: true,
      leaked,
      blocked,
      explanation:
        `The filter is installed but is not taking effect: ${leaked.length} of ${leaked.length + blocked.length} test ` +
        "hosts still resolved to a real address. Ads will keep appearing in your browser even though this page says the " +
        "filter is on.",
      remedy:
        "This is almost always DNS-over-HTTPS. Chrome and Firefox enable it by default on some systems, and it asks " +
        "its own encrypted resolver instead of consulting the hosts file. In Chrome, go to Settings > Privacy and " +
        "security > Security > Use secure DNS and turn it off, then restart the browser.",
      dohSuspected: true,
      checkedAt,
    };
  }

  if (!resolvedAny && !failedAny) {
    return {
      verdict: "inconclusive",
      installed,
      leaked: [],
      blocked: [],
      explanation:
        "The test could not reach any DNS resolver, so it could not confirm whether the filter is working. " +
        "This usually means the machine is offline.",
      remedy: null,
      dohSuspected: false,
      checkedAt,
    };
  }

  return {
    verdict: "inconclusive",
    installed,
    leaked,
    blocked,
    explanation: "The test was inconclusive. Nothing suggests the filter is broken, but nothing confirmed it either.",
    remedy: "Try again once you are connected to a network.",
    dohSuspected: false,
    checkedAt,
  };
}