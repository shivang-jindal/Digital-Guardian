/**
 * Local audit trail.
 *
 * Records security-relevant and state-changing operations. Metadata is an
 * operator decision and must stay minimal: it is written to a plain SQLite file
 * that users will inevitably open, so it never holds message content, only
 * identifiers and outcomes.
 */

import type { Db } from "../database/connection.js";
import { randomUUID } from "node:crypto";

export type AuditEvent =
  | "analysis.created"
  | "analysis.completed"
  | "analysis.failed"
  | "analysis.deleted"
  | "history.cleared"
  | "report.created"
  | "report.deleted"
  | "report.exported"
  | "settings.updated"
  | "credential.set"
  | "credential.cleared"
  | "case.created"
  | "case.updated"
  | "media.inspected"
  | "totp.added"
  | "totp.removed"
  | "totp.renamed"
  | "external.ai.enabled"
  | "external.fetch.enabled"
  | "data.backup.created"
  | "data.backup.restored";

export function recordAudit(
  db: Db,
  event: AuditEvent,
  entity?: { type?: string | null; id?: string | null; meta?: Record<string, unknown> | null },
): void {
  try {
    db.prepare(
      `INSERT INTO audit_events (id, event_type, entity_type, entity_id, metadata)
       VALUES (?, ?, ?, ?, ?)`,
    ).run(
      randomUUID(),
      event,
      entity?.type ?? null,
      entity?.id ?? null,
      entity?.meta ? JSON.stringify(entity.meta) : null,
    );
  } catch {
    // Auditing must never break the operation it is recording.
  }
}

export function recentAudit(db: Db, limit = 100): {
  id: string;
  eventType: string;
  entityType: string | null;
  entityId: string | null;
  createdAt: string;
}[] {
  return db
    .prepare(`SELECT id, event_type, entity_type, entity_id, created_at FROM audit_events ORDER BY created_at DESC LIMIT ?`)
    .all<{ id: string; event_type: string; entity_type: string | null; entity_id: string | null; created_at: string }>(limit)
    .map((r) => ({
      id: r.id,
      eventType: r.event_type,
      entityType: r.entity_type,
      entityId: r.entity_id,
      createdAt: r.created_at,
    }));
}