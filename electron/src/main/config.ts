/**
 * Provider configuration resolution.
 *
 * A provider is "configured" only if a real credential exists. Configuration
 * is resolved from two places, in priority order:
 *
 *   1. Environment variables - how a developer runs it, and how CI runs it.
 *   2. The OS-encrypted credential store - how an installed app is configured.
 *
 * Everything downstream asks this module and never reads process.env directly,
 * so there is exactly one definition of "is this provider available".
 *
 * An environment variable set to a blank value means UNSET, not "empty string".
 * Templates show these lines commented out with no value, so uncommenting one
 * without filling it in is an everyday accident - and a blank base URL used to
 * make a perfectly good API key silently fall through and disappear.
 */

import type { ProviderStatusInfo, Settings } from "@nalorel/shared";
import { getCredential, hasCredential, type ProviderName } from "./security/credentials.js";

/**
 * Which vendor's wire format a provider speaks. Search is the only provider
 * with more than one supported dialect, so this is set by resolveSearch() and
 * absent everywhere else.
 */
export type SearchProviderKind = "brave" | "tavily";

export interface ResolvedProviderConfig {
  apiKey: string | null;
  baseUrl: string;
  model?: string;
  providerKind?: SearchProviderKind;
  source: "env" | "secure-store" | null;
}

const AI_BASE_URL =
  process.env.DG_AI_BASE_URL || process.env.AI_BASE_URL || "https://api.openai.com/v1";
const AI_MODEL = process.env.DG_AI_MODEL || process.env.AI_MODEL || "gpt-4o-mini";

/**
 * Search dialects. `brave` is the shape the adapter was originally written
 * against and remains the default. `tavily` is the same capability expressed
 * against a provider whose free tier needs no card - see .env.example.
 * Setting DG_SEARCH_BASE_URL overrides whichever default matches the dialect.
 */
const BRAVE_SEARCH_URL = "https://api.search.brave.com/res/v1/web/search";
const TAVILY_SEARCH_URL = "https://api.tavily.com/search";

/**
 * Default base URL for threat intelligence: Google Safe Browsing v4, which is
 * exactly the protocol threatIntel.ts speaks (POST /threatMatches:find with an
 * x-goog-api-key header). Google documents this API as free of charge for
 * non-commercial use, so this is the zero-cost default rather than a placeholder.
 */
export const DEFAULT_THREAT_INTEL_BASE_URL = "https://safebrowsing.googleapis.com/v4";

export function resolveAi(): ResolvedProviderConfig {
  const envKey = process.env.DG_AI_API_KEY || process.env.AI_API_KEY || null;
  if (envKey) {
    return { apiKey: envKey, baseUrl: AI_BASE_URL, model: AI_MODEL, source: "env" };
  }
  const stored = getCredential("ai");
  if (stored) {
    return { apiKey: stored.apiKey, baseUrl: AI_BASE_URL, model: AI_MODEL, source: "secure-store" };
  }
  return { apiKey: null, baseUrl: AI_BASE_URL, model: AI_MODEL, source: null };
}

/**
 * Which search API the adapter should speak. Read once here so that the base
 * URL default and the request/response mapping can never disagree about it.
 * An unrecognised value falls back to `brave`, which is also the default.
 */
export function resolveSearchProvider(): SearchProviderKind {
  const raw = (process.env.DG_SEARCH_PROVIDER || process.env.SEARCH_PROVIDER || "brave").trim().toLowerCase();
  return raw === "tavily" ? "tavily" : "brave";
}

export function resolveSearch(): ResolvedProviderConfig {
  const providerKind = resolveSearchProvider();
  const baseUrl =
    process.env.DG_SEARCH_BASE_URL ||
    process.env.SEARCH_BASE_URL ||
    (providerKind === "tavily" ? TAVILY_SEARCH_URL : BRAVE_SEARCH_URL);
  const envKey = process.env.DG_SEARCH_API_KEY || process.env.SEARCH_API_KEY || null;
  if (envKey) return { apiKey: envKey, baseUrl, providerKind, source: "env" };
  const stored = getCredential("search");
  if (stored) return { apiKey: stored.apiKey, baseUrl, providerKind, source: "secure-store" };
  return { apiKey: null, baseUrl, providerKind, source: null };
}

export function resolveThreatIntel(): ResolvedProviderConfig {
  const envKey = process.env.DG_THREAT_INTEL_API_KEY || process.env.THREAT_INTEL_API_KEY || null;
  const envBase = process.env.DG_THREAT_INTEL_BASE_URL || process.env.THREAT_INTEL_BASE_URL || null;
  const baseUrl = envBase || DEFAULT_THREAT_INTEL_BASE_URL;
  // A key on its own is now sufficient: threatIntel.ts speaks Safe Browsing v4,
  // which is the default above. Previously both variables were required, so a
  // key set without a base URL fell through to the credential store and was
  // silently discarded, and the secure-store path defaulted to a URLhaus base
  // URL that this protocol cannot talk to - which meant a key saved from
  // Settings never worked either. Neither failure was visible from outside:
  // "not configured" and "silently ignored" look identical in the UI.
  if (envKey) return { apiKey: envKey, baseUrl, source: "env" };
  const stored = getCredential("threatIntel");
  if (stored) return { apiKey: stored.apiKey, baseUrl, source: "secure-store" };
  return { apiKey: null, baseUrl, source: null };
}

const PROVIDER_META: Record<ProviderName, { label: string; capability: string }> = {
  ai: {
    label: "Language model (AI review)",
    capability: "Adds a written second opinion on top of the local rules. Sends the text you submit to the provider you configured.",
  },
  search: {
    label: "Web search (evidence)",
    capability: "Lets Verify retrieve real sources. Without it, claims are reported as having no external evidence - they are never given invented citations.",
  },
  threatIntel: {
    label: "Threat intelligence",
    capability: "Adds known-malicious domain reputation to Detect. Local URL analysis runs with or without it.",
  },
  mediaForensics: {
    label: "Media forensics",
    capability: "Assesses images, audio and video for manipulation. Not implemented in this release - the UI reports it as unavailable rather than pretending to work.",
  },
  exposure: {
    label: "Exposure checking",
    capability: "Checks whether an email address appears in a known breach list. Not implemented in this release.",
  },
  virusTotal: {
    label: "VirusTotal file reputation",
    capability:
      "Adds cloud file reputation: only a SHA-256 hash of a file is sent, never the file itself. Requires a free VirusTotal API key.",
  },
};

export function providerStatusList(settings: Settings): ProviderStatusInfo[] {
  return (Object.keys(PROVIDER_META) as ProviderName[]).map((provider) => {
    const meta = PROVIDER_META[provider];
    let configured = false;
    if (provider === "ai") configured = Boolean(resolveAi().apiKey);
    else if (provider === "search") configured = Boolean(resolveSearch().apiKey);
    else if (provider === "threatIntel") configured = Boolean(resolveThreatIntel().apiKey);
    else configured = hasCredential(provider);

    return {
      provider,
      label: meta.label,
      configured,
      credentialPresent: hasCredential(provider),
      lastCheckedAt: null,
      lastCheckOk: null,
      lastCheckMessage: null,
      capability: meta.capability,
    };
  });
}