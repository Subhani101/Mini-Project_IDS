-- Migration 005: Automatic & Custom Reports indexes, Report Versions, and Compliance Records
-- Column additions on `reports` are applied idempotently in db._migrate_schema().

CREATE UNIQUE INDEX IF NOT EXISTS idx_reports_auto_case_unique
    ON reports(case_id)
    WHERE report_kind = 'automatic' AND case_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_reports_kind_status
    ON reports(report_kind, status, created_at DESC);

CREATE TABLE IF NOT EXISTS report_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL,
    edited_by TEXT NOT NULL,
    edited_by_name TEXT NOT NULL,
    edited_at TEXT NOT NULL,
    UNIQUE(report_id, version)
);

CREATE INDEX IF NOT EXISTS idx_report_versions_report_id
    ON report_versions(report_id, version DESC);

CREATE TABLE IF NOT EXISTS compliance_records (
    id TEXT PRIMARY KEY,
    incident_id TEXT REFERENCES incidents(id),
    alert_id INTEGER REFERENCES alerts(id) ON DELETE CASCADE,
    case_id TEXT REFERENCES case_reports(id) ON DELETE CASCADE,
    report_id TEXT UNIQUE NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    framework TEXT NOT NULL DEFAULT 'ISO-27001',
    category TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'Medium',
    resolution_details TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending_review' CHECK (
        status IN ('pending_review', 'under_review', 'compliant', 'non_compliant', 'requires_attention')
    ),
    review_status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by TEXT,
    reviewed_by_name TEXT NOT NULL DEFAULT '',
    reviewed_at TEXT,
    review_reason TEXT NOT NULL DEFAULT '',
    last_updated TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_compliance_status
    ON compliance_records(status, last_updated DESC);

CREATE INDEX IF NOT EXISTS idx_compliance_alert_id
    ON compliance_records(alert_id);
