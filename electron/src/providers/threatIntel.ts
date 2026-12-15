/**
 * Threat-intelligence adapter (Detect module).
 *
 * Google Safe Browsing lookup is used as the reference implementation.
 *
 * IMPORTANT SEMANTICS, which the UI depends on:
 *   - `clean`     => the URL is not on this list. It does NOT mean safe.
 *   - `malicious` => a positive match on this provider's list.
 *   - `suspicious`=> a softer classification (e.g. phishing reports).
 *   - `unknown`   => no verdict available (not configured, rate limited, or the
 *                   provider could not answer). Never rendered as "safe".
 */

import type { ThreatIntelAdapter, ThreatIntelResult } from "@nalorel/shared";
import { DEFAULT_THREAT_INTEL_BASE_URL } from "../main/config.js";
import type { ResolvedProviderConfig } from "../main/config.js";

/** Google publishes these ThreatType enumerations. */
const THREAT_TYPES: Record<string, string> = {
  MALWARE: "Malware distribution",
  SOCIAL_ENGINEERING: "Phishing or social engineering",
  UNAUTHORIZED_SOFTWARE: "Unauthorised software download",
  THREAT_TYPE_UNSPECIFIED: "Unspecified threat",
};

const THREAT_LIST_TYPES = [
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNAUTHORIZED_SOFTWARE",
  "THREAT_TYPE_UNSPECIFIED",
];

export function createThreatIntelAdapter(cfg: ResolvedProviderConfig): ThreatIntelAdapter | null {
  if (!cfg.apiKey) return null;

  const apiKey = cfg.apiKey;
  // Safe Browsing has no custom base URL; other providers may. Sharing the
  // constant with config.ts means the resolved default and this fallback can
  // never drift apart - the last time they disagreed, config.ts pushed a
  // URLhaus base URL through here and every lookup 404'd.
  const baseUrl = cfg.baseUrl || DEFAULT_THREAT_INTEL_BASE_URL;

  return {
    async lookup(url: string): Promise<ThreatIntelResult> {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8000);

      let response: Response;
      try {
        response = await fetch(`${baseUrl}/threatMatches:find`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": apiKey,
          },
          body: JSON.stringify({
            client: { clientId: "nalorel", clientVersion: "1.0.0" },
            threatInfo: {
              threatTypes: THREAT_LIST_TYPES,
              platformTypes: ["ANY_PLATFORM"],
              threatEntryTypes: ["URL"],
              threatEntries: [{ url }],
            },
          }),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }

      if (!response.ok) {
        throw new Error(`Threat intel provider responded with HTTP ${response.status}`);
      }

      const payload = (await response.json()) as {
        matches?: { threatType?: string }[];
      };
      const matches = payload.matches ?? [];
      if (matches.length === 0) {
        return { verdict: "clean", categories: [], source: "google_safe_browsing" };
      }

      const categories = matches
        .map((m) => (m.threatType ? THREAT_TYPES[m.threatType] ?? m.threatType : "Unspecified threat"))
        // Deduplicate: Safe Browsing often returns several entries per URL.
        .filter((c, i, arr) => arr.indexOf(c) === i);

      const isMalware = matches.some((m) => m.threatType === "MALWARE");
      return {
        verdict: isMalware ? "malicious" : "suspicious",
        categories,
        source: "google_safe_browsing",
      };
    },
  };
}
