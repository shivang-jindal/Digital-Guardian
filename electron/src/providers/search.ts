/**
 * Evidence search adapter (Verify module).
 *
 * Without a configured key the Verify module cannot gather external evidence,
 * and says so. It does NOT invent citations - this is the single most
 * important behavioural rule in the product, because a plausible-looking but
 * fabricated source is worse than no answer.
 *
 * Two dialects are supported, selected by `providerKind` from config:
 *
 *   - `brave`  The reference implementation: GET with q/count parameters, the
 *              X-Subscription-Token header, and a `web.results[]` response.
 *              Free monthly credit, but a card on file is required.
 *   - `tavily` POST with a JSON body, Bearer auth, and a flat `results[]`
 *              response whose snippet field is called `content`. Its free
 *              monthly credit does not require a card.
 *
 * Supporting another provider means writing one request/mapping pair. The
 * SearchResult contract, the null-when-unconfigured behaviour and the
 * truncation limits are shared, so they cannot drift between providers.
 */

import type { SearchAdapter, SearchResult } from "@nalorel/shared";

import type { ResolvedProviderConfig } from "../main/config.js";

interface BraveResponse {
  web?: {
    results?: {
      url?: string;
      title?: string;
      description?: string;
      age?: string;
      page_age?: string;
    }[];
  };
}

interface TavilyResponse {
  results?: {
    url?: string;
    title?: string;
    content?: string;
    /** Only present when include_published_date is requested. RFC 1123. */
    published_date?: string | null;
  }[];
}

/** Longest text we keep per field, identical for every dialect. */
const MAX_TITLE_CHARS = 300;
const MAX_SNIPPET_CHARS = 500;

export function createSearchAdapter(cfg: ResolvedProviderConfig): SearchAdapter | null {
  if (!cfg.apiKey) return null;
  if (cfg.providerKind === "tavily") return createTavilyAdapter(cfg.baseUrl, cfg.apiKey);
  return createBraveAdapter(cfg.baseUrl, cfg.apiKey);
}

function createBraveAdapter(baseUrl: string, apiKey: string): SearchAdapter {
  return {
    async search({ query, maxResults = 8 }): Promise<SearchResult[]> {
      const url = new URL(baseUrl);
      url.searchParams.set("q", query);
      url.searchParams.set("count", String(Math.min(maxResults, 20)));

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10_000);

      let response: Response;
      try {
        response = await fetch(url, {
          headers: {
            Accept: "application/json",
            "X-Subscription-Token": apiKey,
          },
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }

      if (!response.ok) {
        throw new Error(`Search provider responded with HTTP ${response.status}`);
      }

      const payload = (await response.json()) as BraveResponse;
      const results = payload.web?.results ?? [];

      return results
        .filter((r): r is typeof r & { url: string } => typeof r.url === "string" && r.url.length > 0)
        .slice(0, maxResults)
        .map((r) => ({
          url: r.url,
          title: typeof r.title === "string" ? r.title.slice(0, MAX_TITLE_CHARS) : null,
          snippet: typeof r.description === "string" ? r.description.slice(0, MAX_SNIPPET_CHARS) : null,
          publishedAt: normalizeDate(r.page_age ?? r.age),
        }));
    },
  };
}

function createTavilyAdapter(baseUrl: string, apiKey: string): SearchAdapter {
  return {
    async search({ query, maxResults = 8 }): Promise<SearchResult[]> {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 10_000);

      let response: Response;
      try {
        response = await fetch(baseUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            query,
            // Tavily caps this at 20, the same ceiling as Brave's count.
            max_results: Math.min(maxResults, 20),
            // `basic` costs one credit, `advanced` costs two. Pinned so the
            // provider cannot silently spend twice the budget on every search.
            search_depth: "basic",
            // Without this the response carries no dates at all. It is included
            // at no extra cost, so publishedAt can be a fact rather than null.
            include_published_date: true,
          }),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }

      if (!response.ok) {
        throw new Error(`Search provider responded with HTTP ${response.status}`);
      }

      const payload = (await response.json()) as TavilyResponse;
      const results = payload.results ?? [];

      return results
        .filter((r): r is typeof r & { url: string } => typeof r.url === "string" && r.url.length > 0)
        .slice(0, maxResults)
        .map((r) => ({
          url: r.url,
          title: typeof r.title === "string" ? r.title.slice(0, MAX_TITLE_CHARS) : null,
          snippet: typeof r.content === "string" ? r.content.slice(0, MAX_SNIPPET_CHARS) : null,
          publishedAt: normalizeDate(r.published_date ?? undefined),
        }));
    },
  };
}

/**
 * Providers are inconsistent about date formats ("3 days ago", "2024-01-05",
 * an RFC 1123 timestamp, an ISO string). Anything we cannot parse becomes null
 * rather than a guess - a wrong publication date is a fabricated fact.
 *
 * The accepted shapes are enumerated deliberately. Passing everything to
 * `new Date()` would let prose such as "March" or "today, probably" become a
 * confident-looking timestamp, which is exactly what this function exists to
 * prevent.
 */
export function normalizeDate(raw: string | undefined): string | null {
  if (!raw) return null;

  const iso = /^\d{4}-\d{2}-\d{2}/.exec(raw);
  if (iso) {
    const parsed = new Date(raw);
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }

  // Tavily's published_date: RFC 1123, e.g. "Tue, 11 Mar 2025 17:00:00 GMT".
  if (/^[A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} /.test(raw)) {
    const parsed = new Date(raw);
    return Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  }

  const relative = /^(\d+)\s*(minute|min|hour|day|week|month|year)s?\s+ago$/i.exec(raw.trim());
  if (relative) {
    const amount = Number(relative[1]);
    const unit = relative[2]!.toLowerCase();
    const msPerUnit: Record<string, number> = {
      minute: 60_000,
      min: 60_000,
      hour: 3_600_000,
      day: 86_400_000,
      week: 604_800_000,
      month: 2_592_000_000,
      year: 31_536_000_000,
    };
    const ms = msPerUnit[unit];
    if (ms) return new Date(Date.now() - amount * ms).toISOString();
  }

  return null;
}
