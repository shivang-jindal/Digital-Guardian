/**
 * Outbound URL fetching - the SSRF boundary.
 *
 * Fetching a URL that a user typed is the single most dangerous thing this
 * server does, because the destination is fully attacker-controlled. The
 * defences, in the order they apply:
 *
 *  1. Scheme allow-list. Only http and https; `file:`, `gopher:`, `dict:` and
 *     friends never reach the socket layer.
 *  2. Hostname deny-list for names that name internal things
 *     (`localhost`, `*.internal`, cloud metadata hosts).
 *  3. A custom DNS `lookup` installed on the connection agent. Every address
 *     the OS resolves is checked against the blocklist *at connect time*, and
 *     the socket connects to the address that was validated. This is what
 *     defeats DNS rebinding: a second lookup with a short TTL cannot swap in a
 *     private address, because the address we validate is the one we connect to.
 *  4. Redirects are followed manually and re-validated from step 1 each time,
 *     with a hard redirect cap.
 *  5. Whole-request and idle timeouts, plus a response size cap enforced while
 *     streaming so a slow-loris style response cannot exhaust memory.
 *  6. No cookies, no Authorization header, no proxy credentials are ever sent.
 *
 * If `ALLOW_OUTBOUND_FETCH` is not set, `secureFetch` returns an explicit
 * "disabled" result and the Detect/Protect modules fall back to passive
 * analysis and say so in the report.
 */

import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import type { SecureFetchResult } from "@nalorel/shared";
import { logger } from "../lib/logger.js";
import { BLOCKED_HOSTNAMES, classifyIp, isPortAllowed } from "./ipGuard.js";

/** Hostnames that name something internal even before DNS resolution. */
const BLOCKED_HOST_PATTERNS: readonly { test: (h: string) => boolean; reason: string }[] = [
  { test: (h) => h === "localhost" || h.endsWith(".localhost"), reason: "a loopback address" },
  { test: (h) => h.endsWith(".local"), reason: "a local network address" },
  { test: (h) => h.endsWith(".internal"), reason: "an internal address" },
  { test: (h) => h.endsWith(".lan"), reason: "a local network address" },
  { test: (h) => h.endsWith(".home.arpa"), reason: "a home network address" },
];

const DEFAULT_USER_AGENT =
  "nalorel/1.0 (+https://example.invalid/bot; automated safety checker)";

type LookupFn = (
  hostname: string,
  options: dns.LookupOptions,
  callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void,
) => void;

/**
 * Resolve, classify, and only hand back public addresses.
 *
 * Every resolved address must be safe. A name that resolves to both a public and
 * a private address is rejected wholesale rather than filtered, because the
 * private entry is exactly what an attacker uses to reach an internal service.
 */
const guardedLookup: LookupFn = (hostname, options, callback) => {
  dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
    if (err) {
      callback(err, [], undefined);
      return;
    }
    if (addresses.length === 0) {
      const e: NodeJS.ErrnoException = new Error("no addresses");
      e.code = "ENOTFOUND";
      callback(e, [], undefined);
      return;
    }

    const firstBlocked = addresses.map((a) => classifyIp(a.address)).find((v) => !v.safe);
    if (firstBlocked) {
      const e: NodeJS.ErrnoException = new Error(
        `destination resolves to a non-public address (${firstBlocked.reason ?? "unknown"})`,
      );
      e.code = "EBLOCKEDADDRESS";
      logger.warn(
        { scope: "ssrf", hostname, reason: firstBlocked.reason },
        "blocked outbound destination",
      );
      callback(e, [], undefined);
      return;
    }

    if (options.all) {
      callback(null, addresses);
    } else {
      const first = addresses[0]!;
      callback(null, first.address, first.family);
    }
  });
};

const httpAgent = new http.Agent({ lookup: guardedLookup as never, keepAlive: false, maxSockets: 8 });
const httpsAgent = new https.Agent({
  lookup: guardedLookup as never,
  keepAlive: false,
  maxSockets: 8,
  rejectUnauthorized: true,
});

export interface FetchOptions {
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
}

interface Limits {
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
}

/** Internal single-hop result, before redirects are resolved by the caller. */
interface HopResult {
  status: number;
  contentType: string | null;
  body: string | null;
  truncated: boolean;
  /** User-safe failure description. */
  error?: string;
  /** Set when the response was a 3xx with a Location header. */
  redirectTo?: string;
  /** Lower-cased response headers, for the public security-header check. */
  headers?: Record<string, string>;
  /** Raw Set-Cookie values, used only to describe cookie flags to the user. */
  setCookie?: string[];
}

function failedHop(status: number, contentType: string | null, error: string, truncated = false): HopResult {
  return { status, contentType, body: null, truncated, error };
}

/** Steps 1 and 2: reject before any network activity. */
export function validateTarget(rawUrl: string): { url: URL | null; reason?: string } {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { url: null, reason: "That does not look like a valid URL." };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { url: null, reason: "Only http and https links can be checked." };
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (BLOCKED_HOSTNAMES.has(host)) {
    return { url: null, reason: "That address is not permitted." };
  }
  for (const pattern of BLOCKED_HOST_PATTERNS) {
    if (pattern.test(host)) {
      return { url: null, reason: `That link points to ${pattern.reason}, which cannot be checked.` };
    }
  }

  // Node never invokes the custom DNS `lookup` for an IP literal, so the
  // connect-time guard in `guardedLookup` cannot see these: classify them here.
  const literal = host.replace(/^\[|\]$/g, "");
  if (isIP(literal) !== 0) {
    const verdict = classifyIp(literal);
    if (!verdict.safe) {
      return {
        url: null,
        reason: `That address is not permitted (${verdict.reason ?? "internal address"}).`,
      };
    }
  }

  const port = url.port === "" ? null : Number(url.port);
  if (!isPortAllowed(port)) {
    return { url: null, reason: "That port is not permitted." };
  }

  return { url };
}

/**
 * One request, no redirect following.
 *
 * Streams into a bounded buffer; the cap is checked per chunk so an arbitrarily
 * large or slowly-dripped response is cut off rather than buffered.
 */
function requestOnce(url: URL, limits: Limits): Promise<HopResult> {
  return new Promise((resolve) => {
    const isHttps = url.protocol === "https:";
    const transport = isHttps ? https : http;
    let settled = false;
    const finish = (result: HopResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const req = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port === "" ? (isHttps ? 443 : 80) : Number(url.port),
        path: `${url.pathname}${url.search}`,
        method: "GET",
        agent: isHttps ? httpsAgent : httpAgent,
        // Set on both the agent and the request so the guard runs regardless of
        // which layer the resolver is invoked from.
        lookup: guardedLookup as never,
        headers: {
          // Deliberately minimal: no cookies, no auth, no referer.
          "User-Agent": DEFAULT_USER_AGENT,
          Accept: "text/html,application/xhtml+xml,application/json;q=0.9,text/plain;q=0.8",
          "Accept-Language": "en",
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const contentType = typeof res.headers["content-type"] === "string" ? res.headers["content-type"] : null;
        const location = res.headers.location;

        // Normalised once here so callers can rely on lower-case keys.
        const headers: Record<string, string> = {};
        for (const [key, value] of Object.entries(res.headers)) {
          if (typeof value === "string") headers[key.toLowerCase()] = value;
        }
        const setCookie = Array.isArray(res.headers["set-cookie"]) ? (res.headers["set-cookie"] as string[]) : [];

        if (status >= 300 && status < 400) {
          res.resume();
          if (typeof location === "string" && location.length > 0) {
            finish({ status, contentType, body: null, truncated: false, redirectTo: location, headers, setCookie });
          } else {
            finish(failedHop(status, contentType, "The site sent a redirect without saying where to."));
          }
          return;
        }

        if (status < 200 || status >= 300) {
          res.resume();
          finish(failedHop(status, contentType, `The site responded with HTTP ${status}.`));
          return;
        }

        const declared = Number(res.headers["content-length"] ?? "0");
        if (Number.isFinite(declared) && declared > limits.maxBytes) {
          res.destroy();
          finish(
            failedHop(
              status,
              contentType,
              "The page is larger than this checker is willing to download.",
              true,
            ),
          );
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        res.on("data", (chunk: Buffer) => {
          if (truncated) return;
          total += chunk.length;
          if (total > limits.maxBytes) {
            truncated = true;
            const overflow = total - limits.maxBytes;
            chunks.push(overflow > 0 ? chunk.subarray(0, Math.max(0, chunk.length - overflow)) : chunk);
            res.destroy();
            // The headers arrived with the response and are still valid even
            // though the body was cut short - dropping them would make every
            // security-header check report "missing" on a large page.
            finish({ status, contentType, body: Buffer.concat(chunks).toString("utf8"), truncated, headers, setCookie });
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          if (truncated) return; // already finished by the data handler
          finish({ status, contentType, body: Buffer.concat(chunks).toString("utf8"), truncated: false, headers, setCookie });
        });

        res.on("error", () => {
          if (truncated) return;
          finish({
            ...failedHop(status, contentType, "The connection failed while reading the response."),
            headers,
            setCookie,
          });
        });
      },
    );

    req.setTimeout(limits.timeoutMs, () => {
      req.destroy();
      finish(failedHop(0, null, "The site took too long to respond."));
    });

    req.on("error", (err: NodeJS.ErrnoException) => {
      const blocked = err.code === "EBLOCKEDADDRESS";
      logger.warn(
        { scope: "ssrf", code: err.code, hostname: url.hostname, message: err.message },
        "outbound request blocked or failed",
      );
      // Raw resolver/socket errors can reveal internal infrastructure, so the
      // user receives a generic description and detail stays in the log.
      finish(
        failedHop(
          0,
          null,
          blocked
            ? "This link resolves to a network address that cannot be checked for safety."
            : "The site could not be reached.",
        ),
      );
    });

    req.end();
  });
}

/** Conservative defaults; overridable per call. */
const FETCH_TIMEOUT_MS = Number(process.env.DG_FETCH_TIMEOUT_MS ?? 8_000);
const FETCH_MAX_BYTES = Number(process.env.DG_FETCH_MAX_BYTES ?? 1_048_576);
const FETCH_MAX_REDIRECTS = Number(process.env.DG_FETCH_MAX_REDIRECTS ?? 3);

/**
 * Outbound fetching is OFF unless the user turns it on in Settings.
 *
 * This is the single largest SSRF surface in the product: it makes the machine
 * issue requests to an address the user typed. Off by default, and the engine
 * sets it per analysis from the user's saved preference.
 */
let fetchEnabled = false;

export function setFetchEnabled(enabled: boolean): void {
  fetchEnabled = enabled;
}

function isFetchEnabled(): boolean {
  return fetchEnabled;
}

/**
 * The exported fetcher.
 *
 * Follows redirects manually so each hop is re-validated. Returns a result
 * object in every case; it never throws for network reasons.
 */
export async function secureFetch(rawUrl: string, options: FetchOptions = {}): Promise<SecureFetchResult> {
  if (!isFetchEnabled()) {
    return {
      ok: false,
      status: 0,
      finalUrl: null,
      contentType: null,
      body: null,
      reason: "Link fetching is turned off, so only structural checks were performed. You can enable it in Settings if you want the page to be retrieved.",
      redirects: [],
      truncated: false,
    };
  }

  const limits: Limits = {
    timeoutMs: options.timeoutMs ?? FETCH_TIMEOUT_MS,
    maxBytes: options.maxBytes ?? FETCH_MAX_BYTES,
    maxRedirects: options.maxRedirects ?? FETCH_MAX_REDIRECTS,
  };

  const redirects: string[] = [];
  let currentUrl: URL;
  const initial = validateTarget(rawUrl);
  if (!initial.url) {
    return {
      ok: false,
      status: 0,
      finalUrl: null,
      contentType: null,
      body: null,
      reason: initial.reason,
      redirects,
      truncated: false,
    };
  }
  currentUrl = initial.url;

  for (let hop = 0; hop <= limits.maxRedirects; hop++) {
    const result = await requestOnce(currentUrl, limits);

    if (!result.redirectTo) {
      return {
        ok: result.error === undefined,
        status: result.status,
        finalUrl: currentUrl.toString(),
        contentType: result.contentType,
        body: result.body,
        reason: result.error,
        redirects,
        truncated: result.truncated,
      };
    }

    if (hop === limits.maxRedirects) {
      return {
        ok: false,
        status: result.status,
        finalUrl: currentUrl.toString(),
        contentType: result.contentType,
        body: null,
        reason: "The link redirected too many times, so it could not be checked safely.",
        redirects,
        truncated: false,
      };
    }

    // Resolve against the current URL so a relative Location cannot escape the
    // scheme/host checks applied at the top of the next iteration.
    let next: URL;
    try {
      next = new URL(result.redirectTo, currentUrl);
    } catch {
      return {
        ok: false,
        status: result.status,
        finalUrl: currentUrl.toString(),
        contentType: result.contentType,
        body: null,
        reason: "The site redirected to an address that could not be understood.",
        redirects,
        truncated: false,
      };
    }

    const validated = validateTarget(next.toString());
    if (!validated.url) {
      return {
        ok: false,
        status: result.status,
        finalUrl: null,
        contentType: result.contentType,
        body: null,
        reason: `The link redirected somewhere that cannot be checked: ${validated.reason ?? "unsupported address"}`,
        redirects: [...redirects, next.toString()],
        truncated: false,
      };
    }

    redirects.push(validated.url.toString());
    currentUrl = validated.url;
  }

  return {
    ok: false,
    status: 0,
    finalUrl: null,
    contentType: null,
    body: null,
    reason: "The link redirected too many times, so it could not be checked safely.",
    redirects,
    truncated: false,
  };
}

/**
 * HTML to readable text.
 *
 * A naive tag stripper, deliberately not a full parser. The output is always
 * treated as untrusted data: never executed, never used as instructions.
 */
export function extractReadableText(html: string, maxChars = 200_000): string {
  let text = html.slice(0, maxChars * 3);
  text = text.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ");
  text = text.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ");
  text = text.replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ");
  text = text.replace(/<!--[\s\S]*?-->/g, " ");
  text = text.replace(/<\/(p|div|br|li|tr|h[1-6]|section|article)>/gi, "\n");
  text = text.replace(/<[^>]+>/g, " ");
  text = text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCharCode(Number(d)))
    .replace(/&[a-z]+;/gi, " ");
  text = text.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
  return text.slice(0, maxChars);
}

/** Collect script/img/iframe sources, used for public tracker detection. */
export function extractScriptSources(html: string, max = 500): string[] {
  const sources: string[] = [];
  const re = /<(?:script|img|iframe)\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(html)) !== null && sources.length < max) {
    if (match[1]) sources.push(match[1]);
  }
  return sources;
}

/**
 * Fetch a URL for the public website checks, returning headers alongside the
 * body. Shares the exact same SSRF guard as `secureFetch` - there is no second,
 * weaker fetch path.
 *
 * Returns null when fetching is disabled or the target cannot be checked; the
 * caller reports "not measurable" rather than "no problems found".
 */
export async function fetchForInspection(
  url: string,
  options: { maxBytes?: number } = {},
): Promise<{ status: number; finalUrl: string; headers: Record<string, string>; setCookie: string[]; body: string | null; truncated: boolean } | null> {
  if (!isFetchEnabled()) return null;

  const limits: Limits = {
    timeoutMs: FETCH_TIMEOUT_MS,
    maxBytes: options.maxBytes ?? FETCH_MAX_BYTES,
    maxRedirects: FETCH_MAX_REDIRECTS,
  };

  const initial = validateTarget(url);
  if (!initial.url) return null;
  let currentUrl = initial.url;

  for (let hop = 0; hop <= limits.maxRedirects; hop++) {
    const result = await requestOnce(currentUrl, limits);
    if (result.redirectTo && hop < limits.maxRedirects) {
      try {
        const next = new URL(result.redirectTo, currentUrl);
        const validated = validateTarget(next.toString());
        if (!validated.url) return null;
        currentUrl = validated.url;
        continue;
      } catch {
        return null;
      }
    }
    if (result.status < 200 || result.status >= 300) return null;
    return {
      status: result.status,
      finalUrl: currentUrl.toString(),
      headers: result.headers ?? {},
      setCookie: result.setCookie ?? [],
      body: result.body,
      truncated: result.truncated,
    };
  }
  return null;
}
