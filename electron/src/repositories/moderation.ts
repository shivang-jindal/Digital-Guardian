/**
 * Moderation cases (local incident review).
 *
 * A desktop user manages their OWN incidents. There is no cross-user access to
 * solve here - the local database has one principal by definition - but the
 * workflow still mirrors a real moderation queue so that material reviewed
 * here transfers to an organization tool without being relearned.
 *
 * Nothing in this file may impose a consequence on a person. A case records that
 * something looked harmful and what the reviewer decided after looking at it.
 */

import type { Db } from "../database/connection.js";
import type { ModerationCaseView } from "@nalorel/shared";
import { newId, previewOf } from "./analyses.js";

interface CaseRow {
  id: string;
  analysis_id: string;
  category: string | null;
  status: string;
  severity: string | null;
  preview: string;
  resolution_summary: string | null;
  created_at: string;
  updated_at: string;
}

function toView(row: CaseRow): ModerationCaseView {
  return {
    id: row.id,
    analysisId: row.analysis_id,
    category: row.category,
    status: row.status,
    severity: row.severity,
    preview: row.preview,
    resolutionSummary: row.resolution_summary,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createCase(
  db: Db,
  analysisId: string,
  data: { category?: string | null; note?: string | null },
): ModerationCaseView | null {
  const analysis = db
    .prepare(`SELECT input, risk_level FROM analyses WHERE id = ?`)
    .get<{ input: string; risk_level: string | null }>(analysisId);
  if (!analysis) return null;

  const id = newId();
  db.transaction(() => {
    db.prepare(
      `INSERT INTO moderation_cases (id, analysis_id, category, status, severity, preview)
       VALUES (?, ?, ?, 'pending', ?, ?)`,
    ).run(id, analysisId, data.category ?? null, analysis.risk_level, previewOf(analysis.input, 120));

    if (data.note) {
      db.prepare(`INSERT INTO moderation_notes (id, case_id, body) VALUES (?, ?, ?)`).run(newId(), id, data.note);
    }
  });

  return getCase(db, id);
}

export function listCases(db: Db): ModerationCaseView[] {
  return db
    .prepare(`SELECT * FROM moderation_cases ORDER BY updated_at DESC`)
    .all<CaseRow>()
    .map(toView);
}

export function getCase(db: Db, id: string): ModerationCaseView | null {
  const row = db.prepare(`SELECT * FROM moderation_cases WHERE id = ?`).get<CaseRow>(id);
  return row ? toView(row) : null;
}

export function getCaseNotes(db: Db, caseId: string): { body: string; createdAt: string }[] {
  return db
    .prepare(`SELECT body, created_at FROM moderation_notes WHERE case_id = ? ORDER BY created_at ASC`)
    .all<{ body: string; created_at: string }>(caseId)
    .map((r) => ({ body: r.body, createdAt: r.created_at }));
}

/** Legal transitions. A resolved case cannot silently become pending again. */
const NEXT_STATUS: Record<string, string[]> = {
  pending: ["claimed", "escalated", "resolved", "dismissed"],
  claimed: ["escalated", "resolved", "dismissed"],
  escalated: ["resolved", "dismissed"],
  resolved: ["reopened"],
  dismissed: ["reopened"],
  reopened: ["claimed", "escalated", "resolved", "dismissed"],
};

export function updateCase(
  db: Db,
  id: string,
  action: "claim" | "note" | "escalate" | "resolve" | "dismiss" | "reopen",
  payload: { note?: string; resolutionSummary?: string },
): ModerationCaseView | null {
  const existing = db.prepare(`SELECT status FROM moderation_cases WHERE id = ?`).get<{ status: string }>(id);
  if (!existing) return null;

  /*
   * A note is not a status change.
   *
   * It used to fall through to the same branch as `reopen`, which meant a note
   * on a pending case threw "cannot move to reopened" and a note on a resolved
   * one quietly reopened it - two wrong outcomes from one unhandled action.
   * Notes are append-only history attached to whatever state the case is in.
   */
  if (action === "note") {
    if (!payload.note?.trim()) throw new Error("Write the note you want to record.");
    db.transaction(() => {
      db.prepare(`INSERT INTO moderation_notes (id, case_id, body) VALUES (?, ?, ?)`).run(
        newId(),
        id,
        payload.note!.trim(),
      );
      db.prepare(`UPDATE moderation_cases SET updated_at = datetime('now') WHERE id = ?`).run(id);
    });
    return getCase(db, id);
  }

  const target =
    action === "claim"
      ? "claimed"
      : action === "escalate"
        ? "escalated"
        : action === "resolve"
          ? "resolved"
          : action === "dismiss"
            ? "dismissed"
            : "reopened";

  if (!NEXT_STATUS[existing.status]?.includes(target)) {
    throw new Error(`A case that is "${existing.status}" cannot move to "${target}".`);
  }

  db.transaction(() => {
    db.prepare(
      `UPDATE moderation_cases
          SET status = ?,
              resolution_summary = COALESCE(?, resolution_summary),
              updated_at = datetime('now')
        WHERE id = ?`,
    ).run(target, payload.resolutionSummary ?? null, id);

    if (payload.note) {
      db.prepare(`INSERT INTO moderation_notes (id, case_id, body) VALUES (?, ?, ?)`).run(newId(), id, payload.note);
    }
  });

  return getCase(db, id);
}