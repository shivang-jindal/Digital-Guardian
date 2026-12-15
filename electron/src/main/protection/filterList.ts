/**
 * Ad and tracker filter lists.
 *
 * -----------------------------------------------------------------------
 * WHY THIS PARSES A REAL FILTER FORMAT
 *
 * A hardcoded blocklist of a few hundred domains is stale within months, and
 * "I wrote these myself" is not a defence when it blocks a bank login. So
 * Digital Guardian reads the same Adblock Plus syntax that every real blocker uses,
 * which means it can consume EasyList, EasyPrivacy, Peter Lowe's list and
 * anything else published in that format.
 *
 * The format is a documented specification, not anyone's proprietary data:
 *
 *   [Adblock Plus 2.0]          header
 *   ! comment                    comment
 *   ||ads.example^               anchor to a domain and everything under it
 *   /banner/*                    a path fragment
 *   @@||allowed.example^         exception - overrides an earlier rule
 *   ||tracker.com^$third-party   only when requested from another site
 *   ||a.com^$domain=news.com     only on these sites
 *
 * -----------------------------------------------------------------------
 * WHAT IS DELIBERATELY NOT SUPPORTED
 *
 * Cosmetic filtering (hiding the gaps left behind), scriptlet injection and
 * redirect rewriting. Those need a live DOM and a script engine, which this
 * code does not have. The filter engine removes *requests*; it cannot reflow a
 * page. The UI says so rather than implying otherwise.
 */

/** Categories, used for reporting and for the user's own rules. */
export type FilterCategory =
  | "advertising"
  | "analytics"
  | "social"
  | "fingerprinting"
  | "cryptomining"
  | "cookie-consent";

export const FILTER_CATEGORIES: readonly FilterCategory[] = [
  "advertising",
  "analytics",
  "social",
  "fingerprinting",
  "cryptomining",
  "cookie-consent",
];

/**
 * One compiled filter line.
 *
 * `hostSuffix` is the DNS-level part - the bit a hosts file can express.
 * `pathFragment` is the part only an HTTP-aware filter can use.
 */
export interface CompiledFilter {
  readonly raw: string;
  /** Domain and its subdomains. Empty when the rule is path-only. */
  readonly hostSuffix: string;
  /** Path or substring, matched case-insensitively against the full URL. */
  readonly pathFragment: string;
  /** Whether an exception (`@@`) inverts this rule. */
  readonly isException: boolean;
  /** Only block when the request is third-party relative to the top document. */
  readonly thirdPartyOnly: boolean;
  /** If non-empty, only applies on these domains. */
  readonly domains: readonly string[];
  readonly category: FilterCategory;
  /** False when the line could not be understood and was skipped. */
  readonly valid: boolean;
}

/**
 * Patterns that look like filter rules but are not worth acting on.
 *
 * Cosmetic filters, exception-domain rules and unsupported options are
 * counted and reported rather than silently dropped, because a user comparing
 * our blocked count against EasyList's should be able to see why they differ.
 */
export interface ParseStats {
  compiled: number;
  comments: number;
  /** Lines skipped because they use features this engine does not implement. */
  unsupported: number;
  exceptions: number;
}

const CATEGORY_MARKERS: ReadonlyArray<readonly [RegExp, FilterCategory]> = [
  [/\/(analytics|tracking|stats|telemetry|beacon|pixel|metrics)\//i, "analytics"],
  [/\/(ads?|advert|banner|popunder|adserver|adframe|sponsor)/i, "advertising"],
  [/\/(social|facebook|instagram|twitter|x-|tiktok|linkedin|pinterest|snapchat|reddit)/i, "social"],
  [/\/(fingerprint|deviceid|canvas[-_]?fp|cross[-_]?site)/i, "fingerprinting"],
  [/\/(coinhive|cryptoloot|cryptonight|webmine|minero)/i, "cryptomining"],
  [/\/(cookie[-_]?consent|onetrust|cookielaw|cookiebot|trustarc|quantcast)/i, "cookie-consent"],
];

function inferCategory(text: string): FilterCategory {
  for (const [pattern, category] of CATEGORY_MARKERS) {
    if (pattern.test(text)) return category;
  }
  return "advertising";
}

/** `$generator` values that describe a cosmetic or scriptlet rule. */
const COSMETIC_GENERATORS = new Set([
  "##",
  "#@#",
  "#?#",
  "#$#",
  "#%#",
  "##+js",
]);

/**
 * Parse filter-list text into compiled rules.
 *
 * Tolerant by design: one malformed line must never discard a list of 100,000.
 */
export function parseFilterList(text: string): { filters: CompiledFilter[]; stats: ParseStats } {
  const filters: CompiledFilter[] = [];
  const stats: ParseStats = { compiled: 0, comments: 0, unsupported: 0, exceptions: 0 };

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith("!")) {
      stats.comments++;
      continue;
    }

    // A list header, or a cosmetic section we do not implement.
    if (line.startsWith("[")) continue;

    // Cosmetic rules are skipped and counted rather than parsed and misapplied.
    if ([...COSMETIC_GENERATORS].some((g) => line.includes(g))) {
      stats.unsupported++;
      continue;
    }

    const compiled = compileLine(line, stats);
    if (compiled) filters.push(compiled);
  }

  return { filters, stats };
}

function compileLine(line: string, stats: ParseStats): CompiledFilter | null {
  let body = line;
  let isException = false;

  if (body.startsWith("@@")) {
    isException = true;
    stats.exceptions++;
    body = body.slice(2);
  }

  // Options live after the first unescaped '$'.
  const dollar = body.indexOf("$");
  let options = "";
  if (dollar !== -1) {
    options = body.slice(dollar + 1);
    body = body.slice(0, dollar);
  }

  // Anything using an option this engine does not implement is dropped, so it
  // cannot be silently applied as if it were understood.
  const supportedOptionNames = new Set([
    "third-party",
    "3p",
    "domain",
    "denyallow",
    "important",
    "match-case",
  ]);
  for (const option of options.split(",")) {
    const name = option.split("=")[0]?.trim().toLowerCase();
    if (name && !supportedOptionNames.has(name)) {
      stats.unsupported++;
      return null;
    }
  }

  if (options) {
    const lower = options.toLowerCase();
    if (lower.includes("denyallow")) {
      stats.unsupported++;
      return null;
    }
  }

  const thirdPartyOnly = /(^|,)(third-party|3p)(,|$)/i.test(options);

  const domains: string[] = [];
  const domainOption = options.match(/domain=([^,]+)/i);
  if (domainOption?.[1]) {
    for (const entry of domainOption[1].split("|")) {
      const value = entry.trim().replace(/^[~|]/, "").toLowerCase();
      if (value) domains.push(value);
    }
  }

  // Split the anchor into a host part and a path part.
  let hostSuffix = "";
  let pathFragment = "";

  if (body.startsWith("||")) {
    const rest = body.slice(2);
    // The '^' separator marks the end of the hostname.
    const caret = rest.indexOf("^");
    if (caret === -1) {
      hostSuffix = rest.replace(/[?#].*$/, "").toLowerCase();
      pathFragment = rest.slice(hostSuffix.length);
    } else {
      hostSuffix = rest.slice(0, caret).toLowerCase();
      pathFragment = rest.slice(caret + 1);
    }
  } else if (body.startsWith("|")) {
    const rest = body.slice(1);
    hostSuffix = rest.replace(/[?#].*$/, "").toLowerCase();
  } else {
    // A bare path fragment such as /banner/* - applies anywhere.
    pathFragment = body;
  }

  // Strip a trailing wildcard from the host and a trailing '*' from the path.
  hostSuffix = hostSuffix.replace(/\*$/, "");
  pathFragment = pathFragment.replace(/^\^/, "").replace(/\*$/, "");

  if (!hostSuffix && !pathFragment) {
    stats.unsupported++;
    return null;
  }

  stats.compiled++;
  return {
    raw: line,
    hostSuffix,
    pathFragment,
    isException,
    thirdPartyOnly,
    domains,
    category: inferCategory(line),
    valid: true,
  };
}

/**
 * A parsed list plus the indexes needed to match quickly.
 */
export class FilterSet {
  private readonly filters: CompiledFilter[];
  /** Hostname -> rules. The fast path, and the only thing a hosts file can use. */
  private readonly byHost: Map<string, CompiledFilter[]>;
  private readonly pathOnly: CompiledFilter[];
  readonly stats: ParseStats;

  constructor(filters: CompiledFilter[], stats: ParseStats) {
    this.filters = filters;
    this.stats = stats;

    this.byHost = new Map();
    this.pathOnly = [];

    for (const filter of filters) {
      if (filter.hostSuffix) {
        const list = this.byHost.get(filter.hostSuffix);
        if (list) list.push(filter);
        else this.byHost.set(filter.hostSuffix, [filter]);
      } else {
        this.pathOnly.push(filter);
      }
    }
  }

  static parse(text: string): FilterSet {
    const { filters, stats } = parseFilterList(text);
    return new FilterSet(filters, stats);
  }

  get size(): number {
    return this.filters.length;
  }

  all(): readonly CompiledFilter[] {
    return this.filters;
  }

  /**
   * Rules that apply to a hostname, including any on a parent domain.
   *
   * `ads.example.com` must match a rule for `example.com`, so each label
   * boundary is walked upwards. This is what a hosts file has to do too.
   */
  rulesFor(hostname: string): CompiledFilter[] {
    const host = hostname.toLowerCase().replace(/\.$/, "");
    const matches: CompiledFilter[] = [];

    let candidate = host;
    for (;;) {
      const found = this.byHost.get(candidate);
      if (found) matches.push(...found);

      const dot = candidate.indexOf(".");
      // Stop before the bare TLD: a rule on "com" or "co.uk" is never intended.
      if (dot === -1) break;
      const remainder = candidate.slice(dot + 1);
      if (!remainder.includes(".")) break;
      candidate = remainder;
    }

    if (this.pathOnly.length) matches.push(...this.pathOnly);
    return matches;
  }
}

/**
 * Test a URL against a filter set.
 *
 * Returns every rule that matches, exceptions included, so the caller can
 * decide. Order matters: in Adblock Plus semantics an exception anywhere in the
 * list wins, so this returns `blocked` only when no exception matched.
 */
export interface FilterVerdict {
  blocked: boolean;
  /** The blocking rule, when one won. */
  rule: CompiledFilter | null;
  /** The exception that overrode a blocking rule, when one did. */
  exception: CompiledFilter | null;
}

export function matchUrl(
  set: FilterSet,
  url: string,
  topLevelDomain: string,
): FilterVerdict {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { blocked: false, rule: null, exception: null };
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const isThirdParty = !sameSite(host, topLevelDomain.toLowerCase());

  let blocking: CompiledFilter | null = null;
  let exception: CompiledFilter | null = null;

  for (const filter of set.rulesFor(host)) {
    // $domain= restricts a rule to particular sites.
    if (filter.domains.length) {
      const applies =
        filter.domains.some((d) => topLevelDomain === d || topLevelDomain.endsWith(`.${d}`));
      if (!applies) continue;
    }

    // $third-party only applies off-site.
    if (filter.thirdPartyOnly && !isThirdParty) continue;

    if (filter.pathFragment && !parsed.href.toLowerCase().includes(filter.pathFragment)) {
      continue;
    }

    if (filter.isException) {
      exception = filter;
    } else if (!blocking) {
      blocking = filter;
    }
  }

  // An exception beats any blocking rule, matching Adblock Plus semantics.
  return { blocked: exception === null && blocking !== null, rule: blocking, exception };
}

/** Whether two hostnames belong to the same registrable site. */
export function sameSite(host: string, topLevelDomain: string): boolean {
  const a = host.replace(/^www\./, "");
  const b = topLevelDomain.replace(/^www\./, "");
  return a === b || a.endsWith(`.${b}`);
}