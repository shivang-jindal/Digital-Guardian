/**
 * Shared analysis orchestration.
 *
 * Every module - Verify, Detect, Protect, Moderate - runs through here, so
 * validation, consent, provider wiring, persistence and error handling exist
 * exactly once.
 *
 * The lifecycle is deliberately visible in the database:
 *
 *   processing -> completed
 *               -> failed
 *
 * A row that reaches `failed` carries a reason. A row that reaches `completed`
 * with risk `inconclusive` is a completely different thing from a `failed`
 * row, and the UI is built to keep them apart.
 */

import type {
  AnalysisContext,
  AnalysisDetailView,
  Module,
  SubmitAnalysisRequest,
} from "@nalorel/shared";
import { addDays } from "@nalorel/shared";
import type { Db } from "../database/connection.js";
import { AppError } from "../lib/errors.js";
import { getAdapter } from "./modules/index.js";
import { buildDeps } from "../providers/index.js";
import { logger } from "../main/logger.js";
import {
  completeAnalysis,
  createAnalysis,
  failAnalysis,
  findByIdempotencyKey,
  getAnalysis,
  toDetail,
} from "../repositories/analyses.js";
import { activeReportIdFor, createReport } from "../repositories/reports.js";
import { getSettings } from "../repositories/settings.js";
import { recordAudit } from "../repositories/audit.js";

/** Single local principal. A desktop install has exactly one user by design. */
const LOCAL_USER_ID = "local";

const MAX_TEXT_CHARS = 60_000;

/**
 * Control characters that would corrupt the stored preview and can smuggle
 * content into exported plain text. Tab, LF and CR are legitimate and allowed.
 */
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

export interface RunAnalysisResult {
  analysis: AnalysisDetailView;
  deduplicated: boolean;
}

/**
 * Normalise and validate before anything expensive happens.
 *
 * Returns the cleaned input rather than mutating in place, so the stored value
 * and the analysed value are provably the same thing.
 */
function normalizeInput(module: Module, input: string): string {
  const trimmed = input.replace(/\r\n/g, "\n").trim();
  if (!trimmed) {
    throw new AppError(
      "validation_failed",
      "There is nothing to analyse. Enter a claim, link or message first.",
    );
  }
  if (trimmed.length > MAX_TEXT_CHARS) {
    throw new AppError(
      "payload_too_large",
      `That input is ${trimmed.length.toLocaleString()} characters. The limit is ${MAX_TEXT_CHARS.toLocaleString()} - try analysing the part that matters.`,
    );
  }
  if (CONTROL_CHARS.test(trimmed)) {
    throw new AppError(
      "validation_failed",
      "That input contains control characters that cannot be analysed.",
    );
  }
  if (module === "verify" && trimmed.length < 12) {
    throw new AppError(
      "validation_failed",
      "Enter a full sentence so there is something specific to check.",
    );
  }
  return trimmed;
}

export async function runAnalysis(
  db: Db,
  request: SubmitAnalysisRequest,
): Promise<RunAnalysisResult> {
  // A retried request must not become a second analysis or a second provider call.
  if (request.idempotencyKey) {
    const existing = findByIdempotencyKey(db, request.idempotencyKey);
    if (existing && existing.status === "completed") {
      const row = getAnalysis(db, existing.id)!;
      return {
        analysis: toDetail(row, activeReportIdFor(db, row.id)),
        deduplicated: true,
      };
    }
  }

  const input = normalizeInput(request.module, request.input);
  const settings = getSettings(db);

  // Consent is per-analysis. The setting is only the default for the checkbox.
  const deps = buildDeps({
    allowExternalAi: request.allowExternalAi,
    // Existing Detect/Protect behaviour remains governed by Settings. Verify
    // URL ingestion additionally requires an explicit per-submission opt-in.
    performPageFetch:
      request.inputType === "claim_url"
        ? request.allowPageFetch === true
        : settings.performPageFetch,
  });

  const expiresAt = addDays(new Date(), settings.retentionDays).toISOString();

  const analysisId = createAnalysis(db, {
    module: request.module,
    inputType: request.inputType,
    input,
    context: request.context ?? null,
    idempotencyKey: request.idempotencyKey ?? null,
    expiresAt,
  });
  recordAudit(db, "analysis.created", {
    type: "analysis",
    id: analysisId,
    meta: { module: request.module },
  });

  const ctx: AnalysisContext = {
    analysisId,
    userId: LOCAL_USER_ID,
    organizationId: null,
    module: request.module,
    inputType: request.inputType,
    input,
    context: request.context ?? null,
    maxTextChars: MAX_TEXT_CHARS,
    maxUploadBytes: 10 * 1024 * 1024,
  };

  try {
    const adapter = getAdapter(request.module);
    const result = await adapter.run(ctx, deps);

    db.transaction(() => {
      completeAnalysis(db, analysisId, result);
      if (request.saveReport) {
        createReport(db, analysisId, request.reportTitle?.trim() || defaultTitle(request.module, result.summary));
      }
    });

    recordAudit(db, "analysis.completed", {
      type: "analysis",
      id: analysisId,
      meta: { module: request.module, risk: result.risk.level, external: result.sources.length > 0 },
    });

    const row = getAnalysis(db, analysisId)!;
    return { analysis: toDetail(row, activeReportIdFor(db, analysisId)), deduplicated: false };
  } catch (err) {
    // A provider outage must not leave a half-written report behind: the row
    // records the failure and the UI explains which check could not run.
    const message =
      err instanceof AppError
        ? err.userMessage
        : "The analysis could not be completed. Nothing was saved as a result.";
    failAnalysis(db, analysisId, message);
    recordAudit(db, "analysis.failed", {
      type: "analysis",
      id: analysisId,
      meta: { module: request.module },
    });
    logger.error("analysis failed", { module: request.module, analysisId, error: String(err) });
    throw err instanceof AppError ? err : new AppError("analysis_failed", message);
  }
}

function defaultTitle(module: Module, summary: string): string {
  const label = summary.length > 80 ? `${summary.slice(0, 80)}…` : summary;
  return `${module[0]!.toUpperCase()}${module.slice(1)} report: ${label}`;
}
