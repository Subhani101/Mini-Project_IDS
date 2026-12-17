-- Migration 003: Alert Case Reports for the Alerts Investigation & Closure Workflow
-- Non-destructive, idempotent schema additions.

CREATE TABLE IF NOT EXISTS case_reports (
    id TEXT PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    classification TEXT NOT NULL CHECK (classification IN ('True Positive', 'False Positive')),
    rationale TEXT NOT NULL DEFAULT '',
    report_html TEXT NOT NULL,
    requires_escalation TEXT NOT NULL CHECK (requires_escalation IN ('Yes', 'No')),
    incident_id TEXT REFERENCES incidents(id),
    incident_code TEXT,
    analyst_id TEXT NOT NULL REFERENCES users(id),
    analyst_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_case_reports_alert ON case_reports(alert_id);
CREATE INDEX IF NOT EXISTS idx_case_reports_created ON case_reports(created_at DESC);
