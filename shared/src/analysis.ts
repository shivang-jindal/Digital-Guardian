/**
 * The shared analysis contract.
 *
 * Every module (Verify, Detect, Protect, Moderate) produces the same shape, so
 * the engine, storage, report renderer, export and dashboard only have to
 * understand one format. Module-specific detail lives in `structured`, which
 * is validated by a per-module schema before it is persisted.
 */

import type {
  ConfidenceLevel,
  FindingSeverity,
  InputType,
  Module,
  ProviderStatus,
  Verdict,
} from "./enums";
import type { RiskAssessment } from "./risk";

export interface FindingDraft {
  /** Stable machine key, e.g. "url.brand_lookalike". Unique within a report. */
  id?: string;
  /** Human-facing group, e.g. "phishing", "privacy", "harassment". */
  category: string;
  severity: FindingSeverity;
  /**
   * False for context, caveats and neutral observations. Only signals move the
   * risk level, which prevents "this site has a valid certificate" from
   * cancelling out "this domain impersonates your bank".
   */
  isSignal: boolean;
  title: string;
  explanation: string;
  /** Short quote or technical detail supporting the finding. */
  evidence?: string | null;
  recommendedAction?: string | null;
  confidence?: ConfidenceLevel;
  /** Verbatim source span, for moderation review where restricted. */
  excerpt?: string | null;
}

export interface SourceDraft {
  url: string;
  title: string | null;
  publishedAt: string | null;
  excerpt: string | null;
  stance: "supports" | "contradicts" | "context";
}

export interface ProviderOutcome {
  /** Machine name of the adapter, e.g. "search", "ai", "threat_intel". */
  provider: string;
  status: ProviderStatus;
  /** Safe, user-facing explanation. Must never contain keys or raw upstream errors. */
  detail: string;
  /** Upstream latency, useful for the report footer. */
  latencyMs?: number;
}

export interface AnalysisConfidence {
  level: ConfidenceLevel;
  caveat: string;
}

export interface ModuleAnalysisResult {
  /** One or two sentences describing what happened, in plain language. */
  summary: string;
  risk: RiskAssessment;
  confidence: AnalysisConfidence;
  findings: FindingDraft[];
  sources: SourceDraft[];
  providers: ProviderOutcome[];
  /** Honest statement of what this analysis could NOT determine. */
  limitations: string[];
  recommendedActions: string[];
  /** Verify only. */
  verdict?: Verdict;
  /** Module-specific validated payload. */
  structured?: Record<string, unknown>;
}

/** What the caller is allowed to submit, before plan limits are applied. */
export interface AnalysisContext {
  analysisId: string;
  userId: string;
  organizationId: string | null;
  module: Module;
  inputType: InputType;
  /** Normalized primary input: claim text, message text, URL, etc. */
  input: string;
  /** Optional secondary input (e.g. the message a URL was found in). */
  context?: string | null;
  maxTextChars: number;
  maxUploadBytes: number;
}

/**
 * Everything a module needs from the outside world. Passed explicitly so that
 * adapters stay pure enough to unit-test and so that no module can reach a
 * capability it was not granted.
 */
export interface AnalysisDeps {
  /** Present only when the operator enabled outbound fetching AND the SSRF guard passes. */
  secureFetch?: SecureFetcher;
  /** Optional AI adapter. Omitted entirely when no key is configured. */
  ai?: AiAdapter;
  /** Optional evidence search adapter. Omitted when no key is configured. */
  search?: SearchAdapter;
  /** Optional threat intelligence adapter. Omitted when no key is configured. */
  threatIntel?: ThreatIntelAdapter;
  logger: {
    info(msg: string, meta?: Record<string, unknown>): void;
    warn(msg: string, meta?: Record<string, unknown>): void;
    error(msg: string, meta?: Record<string, unknown>): void;
  };
}

/**
 * The only sanctioned way to request a user-supplied URL. Implementations must
 * re-validate the destination IP after DNS resolution and after every redirect.
 *
 * Implementations return `{ ok: false }` rather than throwing for network
 * conditions, so a module can always record a partial result.
 */
export interface SecureFetcher {
  (url: string, options?: { timeoutMs?: number; maxBytes?: number }): Promise<SecureFetchResult>;
}

export interface SecureFetchResult {
  ok: boolean;
  status: number;
  finalUrl: string | null;
  contentType: string | null;
  body: string | null;
  /** Present when ok === false. Safe to show the user. */
  reason?: string;
  redirects: string[];
  truncated: boolean;
}

export interface AiAdapter {
  /**
   * Returns structured JSON validated against the supplied schema.
   *
   * `schema` is described structurally so the shared package does not depend on
   * a particular validation library's types.
   */
  completeJson<T>(args: {
    system: string;
    user: string;
    schema: {
      parse(value: unknown): T;
      safeParse(value: unknown): { success: true; data: T } | { success: false; error: { issues: unknown[] } };
    };
    schemaName: string;
    maxTokens?: number;
  }): Promise<{ data: T; usage?: { inputTokens: number; outputTokens: number } }>;
}

export interface SearchAdapter {
  search(args: { query: string; maxResults?: number }): Promise<SearchResult[]>;
}

export interface SearchResult {
  url: string;
  title: string | null;
  snippet: string | null;
  publishedAt: string | null;
}

export interface ThreatIntelAdapter {
  lookup(url: string): Promise<ThreatIntelResult>;
}

export interface ThreatIntelResult {
  /** null means "no verdict available", which must not be rendered as "safe". */
  verdict: "malicious" | "suspicious" | "clean" | "unknown";
  categories: string[];
  source: string;
}

/** One module implementation. */
export interface ModuleAdapter {
  module: Module;
  run(ctx: AnalysisContext, deps: AnalysisDeps): Promise<ModuleAnalysisResult>;
}
