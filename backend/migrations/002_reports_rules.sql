-- Migration 002: Generated reports and mitigation rules.
-- Non-destructive, idempotent schema additions for the reports and rules APIs.

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'WEEKLY',
    date_range TEXT NOT NULL DEFAULT '7d',
    format TEXT NOT NULL DEFAULT 'PDF',
    status TEXT NOT NULL DEFAULT 'READY',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_by_id TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at DESC);

CREATE TABLE IF NOT EXISTS mitigation_rules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Active',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mitigation_rules_created_at ON mitigation_rules(created_at DESC);
