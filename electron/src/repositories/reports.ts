/**
 * Saved reports.
 *
 * A report is a named pointer at an analysis, not a copy of it. That keeps one
 * source of truth: if a report and its analysis ever disagreed about the
 * findings, the UI would have no way to decide which was right.
 */

import type { Db } from "../database/connection.js";
import type { Module, ReportView } from "@nalorel/shared";
import { newId } from "./analyses.js";

interface ReportRow {
  id: string;
  analysis_id: string;
  title: string;
  status: string;
  created_at: string;
  expires_at: string | null;
  module: Module;
}

function toView(row: ReportRow): ReportView {
  return {
    id: row.id,
    analysisId: row.analysis_id,
    title: row.title,
    module: row.module,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    status: row.status,
  };
}

export function createReport(db: Db, analysisId: string, title: string): ReportView | null {
  const analysis = db
    .prepare(`SELECT module, expires_at FROM analyses WHERE id = ?`)
    .get<{ module: Module; expires_at: string | null }>(analysisId);
  if (!analysis) return null;

  const id = newId();
  db.prepare(
    `INSERT INTO reports (id, analysis_id, title, expires_at) VALUES (?, ?, ?, ?)`,
  ).run(id, analysisId, title, analysis.expires_at);

  return {
    id,
    analysisId,
    title,
    module: analysis.module,
    createdAt: new Date().toISOString(),
    expiresAt: analysis.expires_at,
    status: "active",
  };
}

export function listReports(db: Db): ReportView[] {
  return db
    .prepare(
      `SELECT r.id, r.analysis_id, r.title, r.status, r.created_at, r.expires_at, a.module
         FROM reports r JOIN analyses a ON a.id = r.analysis_id
        WHERE r.status = 'active'
        ORDER BY r.created_at DESC`,
    )
    .all<ReportRow>()
    .map(toView);
}

export function getReport(db: Db, id: string): ReportRow | null {
  return db
    .prepare(
      `SELECT r.id, r.analysis_id, r.title, r.status, r.created_at, r.expires_at, a.module
         FROM reports r JOIN analyses a ON a.id = r.analysis_id
        WHERE r.id = ? AND r.status = 'active'`,
    )
    .get<ReportRow>(id);
}

export function activeReportIdFor(db: Db, analysisId: string): string | null {
  return (
    db
      .prepare(`SELECT id FROM reports WHERE analysis_id = ? AND status = 'active' LIMIT 1`)
      .get<{ id: string }>(analysisId)?.id ?? null
  );
}

/** Soft delete: a report is evidence, so the row is kept for audit. */
export function deleteReport(db: Db, id: string): boolean {
  return (
    db
      .prepare(`UPDATE reports SET status = 'deleted', updated_at = datetime('now') WHERE id = ? AND status = 'active'`)
      .run(id).changes > 0
  );
}