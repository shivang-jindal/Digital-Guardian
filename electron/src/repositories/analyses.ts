/**
 * Analysis persistence.
 *
 * The JSON columns (findings, sources, providers, limitations, actions,
 * structured) hold a *report*, not a working set. They are written once, at
 * completion, inside the same transaction as the status flip, so a report can
 * never be read as complete while missing its findings.
 *
 * Individual findings are not given their own table: nothing in the product
 * queries across analyses by finding attributes, and a normalised copy would be
 * a second source of truth for the same data.
 */

import type { Db } from "../database/connection.js";
import { randomUUID } from "node:crypto";
import type {
  AnalysisDetailView,
  AnalysisSummaryView,
  AnalysisStatus,
  ConfidenceLevel,
  InputType,
  ListResult,
  Module,
  ModuleAnalysisResult,
  RiskLevel,
  SourceView,
  StatsView,
  Verdict,
} from "@nalorel/shared";
import type { ListAnalysesRequest } from "@nalorel/shared";
import { label } from "@nalorel/shared";

export interface AnalysisRow {
  id: string;
  module: Module;
  input_type: InputType;
  status: AnalysisStatus;
  input: string;
  input_preview: string;
  context: string | null;
  risk_level: RiskLevel | null;
  risk_label: string | null;
  summary: string;
  verdict: Verdict | null;
  confidence_level: ConfidenceLevel | null;
  confidence_caveat: string | null;
  findings_json: string;
  sources_json: string;
  providers_json: string;
  limitations_json: string;
  actions_json: string;
  structured_json: string | null;
  used_external: number;
  idempotency_key: string | null;
  created_at: string;
  completed_at: string | null;
  expires_at: string | null;
}

export function newId(): string {
  return randomUUID();
}

/** Trim a long input down to something safe to show in a list. */
export function previewOf(input: string, max = 160): string {
  const flat = input.replace(/\s+/g, " ").trim();
  return flat.length <= max ? flat : `${flat.slice(0, max)}…`;
}

export function createAnalysis(
  db: Db,
  data: {
    module: Module;
    inputType: InputType;
    input: string;
    context?: string | null;
    idempotencyKey?: string | null;
    expiresAt?: string | null;
  },
): string {
  const id = newId();
  db.prepare(
    `INSERT INTO analyses (id, module, input_type, status, input, input_preview, context, idempotency_key, expires_at)
     VALUES (?, ?, ?, 'processing', ?, ?, ?, ?, ?)`,
  ).run(
    id,
    data.module,
    data.inputType,
    data.input,
    previewOf(data.input),
    data.context ?? null,
    data.idempotencyKey ?? null,
    data.expiresAt ?? null,
  );
  return id;
}

/**
 * Look up a completed or in-flight analysis by idempotency key.
 * Lets a retried or double-clicked request reuse the original instead of
 * spending a second provider call and creating a duplicate row.
 */
export function findByIdempotencyKey(db: Db, key: string): AnalysisRow | null {
  return db
    .prepare(`SELECT * FROM analyses WHERE idempotency_key = ? LIMIT 1`)
    .get<AnalysisRow>(key);
}

/** Human-readable label for a risk level. Presentation only, never a score. */
export function riskLabel(level: RiskLevel | null | undefined): string | null {
  return level ? label(level) : null;
}

export function completeAnalysis(db: Db, id: string, result: ModuleAnalysisResult): void {
  db.prepare(
    `UPDATE analyses
        SET status = 'completed',
            risk_level = ?, risk_label = ?, summary = ?,
            verdict = ?, confidence_level = ?, confidence_caveat = ?,
            findings_json = ?, sources_json = ?, providers_json = ?,
            limitations_json = ?, actions_json = ?, structured_json = ?,
            used_external = ?, completed_at = datetime('now')
      WHERE id = ?`,
  ).run(
    result.risk.level,
    label(result.risk.level),
    result.summary,
    result.verdict ?? null,
    result.confidence.level,
    result.confidence.caveat,
    JSON.stringify(result.findings),
    JSON.stringify(result.sources),
    JSON.stringify(result.providers),
    JSON.stringify(result.limitations),
    JSON.stringify(result.recommendedActions),
    result.structured ? JSON.stringify(result.structured) : null,
    // "External" means data actually came from a third-party service. The local
    // rule engine also reports a provider entry with status "ok", but it runs on
    // this machine; counting it would let a purely local analysis claim that
    // outside data was consulted.
    result.sources.length > 0 ? 1 : 0,
    id,
  );
}

export function failAnalysis(db: Db, id: string, reason: string): void {
  db.prepare(
    `UPDATE analyses
        SET status = 'failed', summary = ?, completed_at = datetime('now')
      WHERE id = ?`,
  ).run(reason.slice(0, 400), id);
}

function parseJson<T>(raw: string, fallback: T): T {
  try {
    const parsed = JSON.parse(raw);
    return (parsed ?? fallback) as T;
  } catch {
    // Corrupt JSON must not take down the history page.
    return fallback;
  }
}

export function toSummary(row: AnalysisRow, reportId: string | null, findingCount: number, sourceCount: number): AnalysisSummaryView {
  return {
    id: row.id,
    module: row.module,
    inputType: row.input_type,
    status: row.status,
    riskLevel: row.risk_level,
    riskLabel: row.risk_label,
    summary: row.summary,
    inputPreview: row.input_preview,
    createdAt: row.created_at,
    completedAt: row.completed_at,
    findingCount,
    sourceCount,
    reportId,
  };
}

export function toDetail(row: AnalysisRow, reportId: string | null): AnalysisDetailView {
  const findings = parseJson<AnalysisDetailView["findings"]>(row.findings_json, []);
  const sources = parseJson<SourceView[]>(row.sources_json, []);
  const providers = parseJson<AnalysisDetailView["providers"]>(row.providers_json, []);

  return {
    ...toSummary(row, reportId, findings.length, sources.length),
    input: row.input,
    context: row.context,
    verdict: row.verdict,
    confidence: row.confidence_level
      ? { level: row.confidence_level, caveat: row.confidence_caveat ?? "" }
      : null,
    findings,
    sources,
    providers,
    limitations: parseJson<string[]>(row.limitations_json, []),
    recommendedActions: parseJson<string[]>(row.actions_json, []),
    structured: row.structured_json ? parseJson<Record<string, unknown>>(row.structured_json, {}) : null,
    expiresAt: row.expires_at,
    usedExternalData: row.used_external === 1,
  };
}

export function getAnalysis(db: Db, id: string): AnalysisRow | null {
  return db.prepare(`SELECT * FROM analyses WHERE id = ?`).get<AnalysisRow>(id);
}

export function listAnalyses(db: Db, q: ListAnalysesRequest): ListResult<AnalysisSummaryView> {
  const where: string[] = [];
  const params: (string | number)[] = [];

  if (q.module) {
    where.push(`a.module = ?`);
    params.push(q.module);
  }
  if (q.status) {
    where.push(`a.status = ?`);
    params.push(q.status);
  }
  if (q.risk) {
    where.push(`a.risk_level = ?`);
    params.push(q.risk);
  }
  if (q.from) {
    where.push(`a.created_at >= ?`);
    params.push(q.from);
  }
  if (q.to) {
    where.push(`a.created_at <= ?`);
    params.push(q.to);
  }
  if (q.q) {
    // Search only the minimised preview, never the raw input column, so a
    // search term cannot be used to confirm the existence of long private text.
    where.push(`a.input_preview LIKE ?`);
    params.push(`%${q.q.replace(/[%_]/g, (m) => `\\${m}`)}%`);
  }

  const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const total = db
    .prepare(`SELECT count(*) AS c FROM analyses a ${clause}`)
    .get<{ c: number }>(...params)?.c ?? 0;

  const rows = db
    .prepare(
      `SELECT a.*, r.id AS report_id
         FROM analyses a
         LEFT JOIN reports r ON r.analysis_id = a.id AND r.status = 'active'
        ${clause}
        ORDER BY a.created_at DESC
        LIMIT ? OFFSET ?`,
    )
    .all<AnalysisRow & { report_id: string | null }>(
      ...params,
      q.pageSize,
      (q.page - 1) * q.pageSize,
    );

  return {
    items: rows.map((row) =>
      toSummary(row, row.report_id ?? null, parseJson<unknown[]>(row.findings_json, []).length, parseJson<unknown[]>(row.sources_json, []).length),
    ),
    total,
    page: q.page,
    pageSize: q.pageSize,
  };
}

export function deleteAnalysis(db: Db, id: string): boolean {
  // ON DELETE CASCADE removes the report, its findings and any moderation case.
  const result = db.prepare(`DELETE FROM analyses WHERE id = ?`).run(id);
  return result.changes > 0;
}

export function clearAllAnalyses(db: Db): number {
  return db.transaction(() => db.prepare(`DELETE FROM analyses`).run().changes);
}

export function getStats(db: Db): StatsView {
  const byModuleRows = db
    .prepare(`SELECT module, count(*) AS c FROM analyses WHERE status = 'completed' GROUP BY module`)
    .all<{ module: string; c: number }>();
  const byRiskRows = db
    .prepare(`SELECT risk_level AS risk, count(*) AS c FROM analyses WHERE status = 'completed' GROUP BY risk_level`)
    .all<{ risk: string | null; c: number }>();

  return {
    byModule: Object.fromEntries(byModuleRows.map((r) => [r.module, r.c])),
    byRisk: Object.fromEntries(byRiskRows.map((r) => [r.risk ?? "unknown", r.c])),
    totalAnalyses: db.prepare(`SELECT count(*) AS c FROM analyses`).get<{ c: number }>()?.c ?? 0,
    totalReports: db.prepare(`SELECT count(*) AS c FROM reports WHERE status = 'active'`).get<{ c: number }>()?.c ?? 0,
    last30Days:
      db
        .prepare(`SELECT count(*) AS c FROM analyses WHERE created_at >= datetime('now','-30 days')`)
        .get<{ c: number }>()?.c ?? 0,
    providerCallsLast30Days:
      db
        .prepare(`SELECT count(*) AS c FROM analyses WHERE used_external = 1 AND created_at >= datetime('now','-30 days')`)
        .get<{ c: number }>()?.c ?? 0,
  };
}

/** Delete anything past its retention date. Returns how many rows went. */
export function sweepExpired(db: Db): number {
  return db.prepare(`DELETE FROM analyses WHERE expires_at IS NOT NULL AND expires_at < datetime('now')`).run().changes;
}