/**
 * Search provider dialect tests.
 *
 * Brave was the original implementation; Tavily is the second dialect, added so
 * a search key can be obtained without a card on file. The Tavily mapping is
 * asserted field by field because a mistranslated response shape does not throw:
 * it quietly yields null snippets in every Verify report that cites the source,
 * which is exactly the silent degradation this product claims not to do.
 *
 * The threat-intelligence cases below are regression tests. Both were broken
 * before - a key set without a base URL was discarded, and a key stored through
 * Settings was sent to a base URL that cannot speak the protocol - and neither
 * failure was visible, because "not configured" and "silently ignored" look
 * identical from the outside.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createSearchAdapter, normalizeDate } from "../src/providers/search.js";
import { resolveSearch, resolveSearchProvider, resolveThreatIntel } from "../src/main/config.js";
import { __resetCache, clearCredential, setCredential } from "../src/main/security/credentials.js";

const GSB = "https://safebrowsing.googleapis.com/v4";
const BRAVE_URL = "https://api.search.brave.com/res/v1/web/search";
const TAVILY_URL = "https://api.tavily.com/search";

const ENV_KEYS = [
  "DG_SEARCH_PROVIDER",
  "SEARCH_PROVIDER",
  "DG_SEARCH_BASE_URL",
  "SEARCH_BASE_URL",
  "DG_SEARCH_API_KEY",
  "SEARCH_API_KEY",
  "DG_THREAT_INTEL_API_KEY",
  "THREAT_INTEL_API_KEY",
  "DG_THREAT_INTEL_BASE_URL",
  "THREAT_INTEL_BASE_URL",
  "DG_TEST_SECURE_STORAGE",
];

let savedEnv: Record<string, string | undefined>;

interface SeenCall {
  url: unknown;
  init?: { method?: string; headers?: Record<string, string>; body?: string };
}

/** Replaces the global fetch and returns a handle for asserting on the request. */
function stubFetch(payload: unknown, status = 200): SeenCall {
  const seen: SeenCall = { url: undefined };
  vi.stubGlobal(
    "fetch",
    async (url: unknown, init?: SeenCall["init"]) => {
      seen.url = url;
      seen.init = init;
      const body = typeof payload === "string" ? payload : JSON.stringify(payload);
      return new Response(body, { status });
    },
  );
  return seen;
}

function adapterFor(providerKind: "brave" | "tavily", apiKey: string, baseUrl: string) {
  const adapter = createSearchAdapter({ apiKey, baseUrl, providerKind, source: "env" });
  expect(adapter).not.toBeNull();
  return adapter!;
}

beforeEach(() => {
  savedEnv = {};
  for (const key of ENV_KEYS) {
    savedEnv[key] = process.env[key];
    delete process.env[key];
  }
  __resetCache();
});

afterEach(() => {
  for (const key of ENV_KEYS) {
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key]!;
  }
  vi.unstubAllGlobals();
});

describe("createSearchAdapter - availability", () => {
  it("creates no adapter for either dialect when no key is configured", () => {
    for (const providerKind of ["brave", "tavily"] as const) {
      expect(createSearchAdapter({ apiKey: null, baseUrl: BRAVE_URL, providerKind, source: null })).toBeNull();
    }
  });
});

describe("createSearchAdapter - brave dialect", () => {
  it("sends a GET with query parameters and the Brave auth header", async () => {
    const seen = stubFetch({ web: { results: [{ url: "https://a.test/1", title: "One", description: "First" }] } });
    const adapter = adapterFor("brave", "brave-key", BRAVE_URL);

    await adapter.search({ query: "hello world", maxResults: 3 });

    expect(String(seen.url)).toContain("q=hello+world");
    expect(String(seen.url)).toContain("count=3");
    expect(seen.init?.method ?? "GET").toBe("GET");
    expect(seen.init?.body).toBeUndefined();
    expect(seen.init?.headers?.["X-Subscription-Token"]).toBe("brave-key");
    expect(seen.init?.headers?.Authorization).toBeUndefined();
  });

  it("maps the web.results shape, including the page_age date field", async () => {
    stubFetch({
      web: {
        results: [
          { url: "https://a.test/1", title: "One", description: "First", page_age: "2024-01-05" },
          // Deliberately malformed entries: dropped, not guessed at.
          { title: "no url", description: "ignored" },
          { description: "no url either" },
        ],
      },
    });
    const adapter = adapterFor("brave", "brave-key", BRAVE_URL);

    const results = await adapter.search({ query: "q" });

    expect(results).toEqual([
      {
        url: "https://a.test/1",
        title: "One",
        snippet: "First",
        publishedAt: "2024-01-05T00:00:00.000Z",
      },
    ]);
  });

  it("clamps the requested count to the provider ceiling of 20", async () => {
    const seen = stubFetch({ web: { results: [] } });
    const adapter = adapterFor("brave", "brave-key", BRAVE_URL);

    await adapter.search({ query: "q", maxResults: 50 });

    expect(String(seen.url)).toContain("count=20");
  });

  it("returns an empty list when the provider reports no results", async () => {
    stubFetch({});
    const adapter = adapterFor("brave", "brave-key", BRAVE_URL);

    expect(await adapter.search({ query: "q" })).toEqual([]);
  });

  it("throws rather than reporting an HTTP failure as no results", async () => {
    stubFetch("rate limited", 429);
    const adapter = adapterFor("brave", "brave-key", BRAVE_URL);

    await expect(adapter.search({ query: "q" })).rejects.toThrow(
      "Search provider responded with HTTP 429",
    );
  });
});

describe("createSearchAdapter - tavily dialect", () => {
  it("sends a POST with Bearer auth and the credit-preserving body", async () => {
    const seen = stubFetch({ results: [] });
    const adapter = adapterFor("tavily", "tvly-key", TAVILY_URL);

    await adapter.search({ query: "hello world", maxResults: 5 });

    expect(seen.url).toBe(TAVILY_URL);
    expect(seen.init?.method).toBe("POST");
    expect(seen.init?.headers?.Authorization).toBe("Bearer tvly-key");
    expect(seen.init?.headers?.["X-Subscription-Token"]).toBeUndefined();

    const sent = JSON.parse(seen.init!.body!);
    expect(sent).toMatchObject({
      query: "hello world",
      max_results: 5,
      // `advanced` costs two credits per search; `basic` costs one. The adapter
      // must never silently move users onto the more expensive depth.
      search_depth: "basic",
      // Without this the response carries no dates and publishedAt is always null.
      include_published_date: true,
    });
  });

  it("maps results[].content to the snippet and reads published_date", async () => {
    stubFetch({
      results: [
        {
          url: "https://b.test/2",
          title: "Two",
          content: "The snippet text.",
          published_date: "Tue, 11 Mar 2025 17:00:00 GMT",
        },
        { url: "https://b.test/3", title: "Three", content: "No date given." },
        // No url: dropped rather than emitted with an empty href.
        { title: "ignored", content: "ignored" },
      ],
    });
    const adapter = adapterFor("tavily", "tvly-key", TAVILY_URL);

    const results = await adapter.search({ query: "q" });

    expect(results).toEqual([
      {
        url: "https://b.test/2",
        title: "Two",
        snippet: "The snippet text.",
        publishedAt: "2025-03-11T17:00:00.000Z",
      },
      { url: "https://b.test/3", title: "Three", snippet: "No date given.", publishedAt: null },
    ]);
  });

  it("clamps max_results to the provider ceiling of 20", async () => {
    const seen = stubFetch({ results: [] });
    const adapter = adapterFor("tavily", "tvly-key", TAVILY_URL);

    await adapter.search({ query: "q", maxResults: 50 });

    expect(JSON.parse(seen.init!.body!).max_results).toBe(20);
  });

  it("truncates an over-long snippet to the same limit as the other dialect", async () => {
    stubFetch({ results: [{ url: "https://b.test/4", title: "T", content: "x".repeat(600) }] });
    const adapter = adapterFor("tavily", "tvly-key", TAVILY_URL);

    const results = await adapter.search({ query: "q" });

    expect(results[0]?.snippet).toHaveLength(500);
  });

  it("throws rather than reporting an HTTP failure as no results", async () => {
    stubFetch({ detail: { error: "Unauthorized: missing or invalid API key." } }, 401);
    const adapter = adapterFor("tavily", "tvly-key", TAVILY_URL);

    await expect(adapter.search({ query: "q" })).rejects.toThrow(
      "Search provider responded with HTTP 401",
    );
  });
});

describe("resolveSearchProvider", () => {
  it("defaults to brave", () => {
    expect(resolveSearchProvider()).toBe("brave");
  });

  it("selects tavily", () => {
    process.env.DG_SEARCH_PROVIDER = "tavily";
    expect(resolveSearchProvider()).toBe("tavily");
  });

  it("accepts case and stray whitespace", () => {
    process.env.DG_SEARCH_PROVIDER = "  TAVILY  ";
    expect(resolveSearchProvider()).toBe("tavily");
  });

  it("falls back to brave rather than an unknown dialect", () => {
    process.env.DG_SEARCH_PROVIDER = "some-other-vendor";
    expect(resolveSearchProvider()).toBe("brave");
  });

  it("honours the unprefixed alias", () => {
    process.env.SEARCH_PROVIDER = "tavily";
    expect(resolveSearchProvider()).toBe("tavily");
  });
});

describe("resolveSearch", () => {
  it("picks the base URL that matches the selected dialect", () => {
    expect(resolveSearch().baseUrl).toBe(BRAVE_URL);

    process.env.DG_SEARCH_PROVIDER = "tavily";
    expect(resolveSearch().baseUrl).toBe(TAVILY_URL);
  });

  it("lets an explicit base URL override the dialect default", () => {
    process.env.DG_SEARCH_PROVIDER = "tavily";
    process.env.DG_SEARCH_BASE_URL = "https://proxy.test/search";

    const cfg = resolveSearch();
    expect(cfg.baseUrl).toBe("https://proxy.test/search");
    expect(cfg.providerKind).toBe("tavily");
  });

  it("reports the source of an environment key", () => {
    process.env.DG_SEARCH_API_KEY = "k";
    const cfg = resolveSearch();
    expect(cfg.apiKey).toBe("k");
    expect(cfg.source).toBe("env");
  });

  it("stays unconfigured when no key exists", () => {
    expect(resolveSearch().apiKey).toBeNull();
    expect(resolveSearch().source).toBeNull();
  });
});

describe("resolveThreatIntel - Google Safe Browsing defaults", () => {
  it("accepts a key on its own, with Safe Browsing as the base URL", () => {
    // Regression: this previously required DG_THREAT_INTEL_BASE_URL alongside
    // the key, so a lone key fell through to the credential store and was
    // discarded without any error anywhere.
    process.env.DG_THREAT_INTEL_API_KEY = "gsb-key";

    const cfg = resolveThreatIntel();
    expect(cfg.apiKey).toBe("gsb-key");
    expect(cfg.baseUrl).toBe(GSB);
    expect(cfg.source).toBe("env");
  });

  it("ignores a blank base URL instead of discarding the key", () => {
    // The template shows this line commented out with no value, so
    // uncommenting it without filling it in produces an empty string. A blank
    // must mean "unset": it previously made the key fall through entirely.
    process.env.DG_THREAT_INTEL_API_KEY = "gsb-key";
    process.env.DG_THREAT_INTEL_BASE_URL = "";

    const cfg = resolveThreatIntel();
    expect(cfg.apiKey).toBe("gsb-key");
    expect(cfg.baseUrl).toBe(GSB);
    expect(cfg.source).toBe("env");
  });

  it("keeps Safe Browsing as the default for a key saved through Settings", () => {
    // Regression: this used to fall back to a URLhaus base URL, which cannot
    // answer a /threatMatches:find request, so a stored key never worked.
    process.env.DG_TEST_SECURE_STORAGE = "1";
    __resetCache();
    setCredential("threatIntel", { apiKey: "stored-key" });

    try {
      const cfg = resolveThreatIntel();
      expect(cfg.apiKey).toBe("stored-key");
      expect(cfg.baseUrl).toBe(GSB);
      expect(cfg.source).toBe("secure-store");
    } finally {
      clearCredential("threatIntel");
      __resetCache();
    }
  });

  it("honours an explicit base URL", () => {
    process.env.DG_THREAT_INTEL_API_KEY = "k";
    process.env.DG_THREAT_INTEL_BASE_URL = "https://proxy.test/safebrowsing/v4";

    expect(resolveThreatIntel().baseUrl).toBe("https://proxy.test/safebrowsing/v4");
  });

  it("stays unconfigured when no key exists", () => {
    const cfg = resolveThreatIntel();
    expect(cfg.apiKey).toBeNull();
    expect(cfg.source).toBeNull();
  });
});

describe("normalizeDate", () => {
  it("accepts an ISO date", () => {
    expect(normalizeDate("2024-01-05")).toBe("2024-01-05T00:00:00.000Z");
  });

  it("accepts the relative form Brave returns", () => {
    const value = normalizeDate("3 days ago");
    expect(value).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    // Three days ago, allowing for the boundary of the assertion itself.
    const age = Date.now() - new Date(value!).getTime();
    expect(age).toBeGreaterThan(2 * 86_400_000);
    expect(age).toBeLessThan(4 * 86_400_000);
  });

  it("accepts the RFC 1123 form Tavily returns", () => {
    expect(normalizeDate("Tue, 11 Mar 2025 17:00:00 GMT")).toBe("2025-03-11T17:00:00.000Z");
  });

  it("returns null rather than a guess", () => {
    expect(normalizeDate(undefined)).toBeNull();
    expect(normalizeDate("")).toBeNull();
    // Prose that `new Date()` would happily parse into a confident timestamp.
    expect(normalizeDate("March")).toBeNull();
    expect(normalizeDate("today, probably")).toBeNull();
    expect(normalizeDate("sometime last year")).toBeNull();
  });

  it("returns null for a well-shaped but impossible date", () => {
    expect(normalizeDate("2019-13-45")).toBeNull();
  });
});
