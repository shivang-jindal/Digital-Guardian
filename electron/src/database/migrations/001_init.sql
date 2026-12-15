-- Digital Guardian local schema.
--
-- Design notes:
--   * SQLite, via Node's built-in `node:sqlite`. No native module, so there is
--     nothing to compile and no Python/compiler on the build machine or the
--     end user's machine.
--   * Foreign keys are ON and deletion behaviour is explicit. An analysis
--     cannot exist without its findings being reachable, and deleting a report
--     must not silently orphan evidence.
--   * CHECK constraints mirror the shared TypeScript enums. TypeScript types
--     disappear at runtime; these do not.
--   * Nothing stores credentials. API keys live in an OS-encrypted file, never
--     in this database.

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version     TEXT PRIMARY KEY,
  applied_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --------------------------------------------------------------------------
-- Analyses
-- --------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analyses (
  id             TEXT PRIMARY KEY,
  module         TEXT NOT NULL CHECK (module IN ('verify','detect','protect','moderate')),
  input_type     TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN ('pending','processing','completed','failed','cancelled')),
  input          TEXT NOT NULL,
  input_preview  TEXT NOT NULL,
  context        TEXT,
  risk_level     TEXT CHECK (risk_level IN ('informational','low','caution','high','inconclusive')),
  risk_label     TEXT,
  summary        TEXT NOT NULL DEFAULT '',
  verdict        TEXT,
  confidence_level TEXT,
  confidence_caveat TEXT,
  findings_json  TEXT NOT NULL DEFAULT '[]',
  sources_json   TEXT NOT NULL DEFAULT '[]',
  providers_json TEXT NOT NULL DEFAULT '[]',
  limitations_json TEXT NOT NULL DEFAULT '[]',
  actions_json   TEXT NOT NULL DEFAULT '[]',
  structured_json TEXT,
  used_external  INTEGER NOT NULL DEFAULT 0,
  idempotency_key TEXT,
  created_at     TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at   TEXT,
  expires_at     TEXT
);

-- History lists filter by module and order by recency on every page load.
CREATE INDEX IF NOT EXISTS idx_analyses_module_created ON analyses(module, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_risk          ON analyses(risk_level, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_status        ON analyses(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_expires       ON analyses(expires_at);

-- Retry protection: the same key must never produce two analyses.
CREATE UNIQUE INDEX IF NOT EXISTS idx_analyses_idempotency
  ON analyses(idempotency_key) WHERE idempotency_key IS NOT NULL;

-- --------------------------------------------------------------------------
-- Reports
-- --------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reports (
  id          TEXT PRIMARY KEY,
  analysis_id TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
  title       TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','deleted')),
  created_at  TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at  TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_analysis ON reports(analysis_id);

-- --------------------------------------------------------------------------
-- Settings
-- --------------------------------------------------------------------------
-- Key/value. NEVER store an API key here: this file is not encrypted and is
-- copied during ordinary backup operations.
CREATE TABLE IF NOT EXISTS settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --------------------------------------------------------------------------
-- Privacy / security checklist
-- --------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS privacy_checklist (
  key        TEXT PRIMARY KEY,
  completed  INTEGER NOT NULL DEFAULT 0 CHECK (completed IN (0,1)),
  note       TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --------------------------------------------------------------------------
-- Moderation cases (local incident review)
-- --------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS moderation_cases (
  id                 TEXT PRIMARY KEY,
  analysis_id         TEXT NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
  category            TEXT,
  status              TEXT NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending','claimed','escalated','resolved','dismissed','reopened')),
  severity            TEXT,
  preview             TEXT NOT NULL DEFAULT '',
  resolution_summary  TEXT,
  created_at          TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON moderation_cases(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS moderation_notes (
  id         TEXT PRIMARY KEY,
  case_id    TEXT NOT NULL REFERENCES moderation_cases(id) ON DELETE CASCADE,
  body       TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_case_notes ON moderation_notes(case_id, created_at);

-- --------------------------------------------------------------------------
-- Audit trail
-- --------------------------------------------------------------------------
-- Records security-relevant and state-changing operations. Deliberately keeps
-- message CONTENT out: an audit row saying "analysis deleted" is useful, an
-- audit row holding the analysed text would turn the log into a shadow copy of
-- every private message the user ever submitted.
CREATE TABLE IF NOT EXISTS audit_events (
  id          TEXT PRIMARY KEY,
  event_type  TEXT NOT NULL,
  entity_type TEXT,
  entity_id   TEXT,
  metadata    TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_entity  ON audit_events(entity_type, entity_id);

-- --------------------------------------------------------------------------
-- Provider health (last genuine connection test, never the credential)
-- --------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS provider_health (
  provider      TEXT PRIMARY KEY,
  checked_at    TEXT,
  ok            INTEGER,
  message       TEXT
);