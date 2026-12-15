/**
 * Provider registry.
 *
 * Builds the dependency bundle handed to each module adapter. An adapter that
 * is not configured is simply absent from the object - modules check for
 * presence and report "not configured" rather than receiving a stub that
 * pretends to work.
 *
 * SECURITY: an adapter is only included when the user has BOTH a credential and,
 * for anything that transmits their text, consented for this analysis. A
 * configured key is necessary but not sufficient.
 */

import type { AnalysisDeps } from "@nalorel/shared";
import { scopedLogger } from "../lib/logger.js";
import { createAiAdapter } from "./ai.js";
import { createSearchAdapter } from "./search.js";
import { createThreatIntelAdapter } from "./threatIntel.js";
import { secureFetch, setFetchEnabled } from "./secureFetch.js";
import { resolveAi, resolveSearch, resolveThreatIntel } from "../main/config.js";

export interface DepsOptions {
  /** False when the user declined to send this input to a third party. */
  allowExternalAi: boolean;
  /** From the user's Settings; governs whether user-supplied URLs are fetched. */
  performPageFetch: boolean;
}

export function buildDeps(options: DepsOptions): AnalysisDeps {
  setFetchEnabled(options.performPageFetch);

  // Search and threat intelligence return reference data rather than analysing
  // the user's text, so they only need a credential - not AI consent.
  const search = createSearchAdapter(resolveSearch());
  const threatIntel = createThreatIntelAdapter(resolveThreatIntel());

  // The AI adapter is the one that receives what the user typed, so it is gated
  // on explicit consent for this specific analysis.
  const ai = options.allowExternalAi ? createAiAdapter(resolveAi()) : null;

  const deps: AnalysisDeps = {
    logger: scopedLogger("analysis"),
    ...(ai ? { ai } : {}),
    ...(search ? { search } : {}),
    ...(threatIntel ? { threatIntel } : {}),
    secureFetch,
  };

  return deps;
}

/** Providers the user has keys for, regardless of consent. Used by Settings. */
export function configuredProviderNames(): string[] {
  const names: string[] = [];
  if (resolveAi().apiKey) names.push("ai");
  if (resolveSearch().apiKey) names.push("search");
  if (resolveThreatIntel().apiKey) names.push("threatIntel");
  return names;
}