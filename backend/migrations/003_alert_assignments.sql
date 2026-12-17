-- Migration 003: Alert Assignments, Status History, and Append-only Investigation Notes
-- Supports the 5-state workflow: New -> Assigned -> Acknowledged -> Investigating -> Resolved

PRAGMA foreign_keys = OFF;

CREATE TABLE IF NOT EXISTS alerts_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id TEXT DEFAULT '',
    row_number INTEGER NOT NULL DEFAULT 0,
    attack_type TEXT NOT NULL,
    confidence REAL NOT NULL,
    severity_weight REAL NOT NULL,
    priority_score REAL NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('High', 'Medium', 'Low')),
    status TEXT NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Assigned', 'Acknowledged', 'Investigating', 'Resolved', 'Unreviewed', 'Confirmed', 'False Positive')),
    needs_review INTEGER NOT NULL DEFAULT 1,
    top_features TEXT NOT NULL DEFAULT '[]',
    source_ip TEXT NOT NULL DEFAULT '',
    dest_ip TEXT NOT NULL DEFAULT '',
    src_port INTEGER NOT NULL DEFAULT 0,
    dst_port INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    flow_start TEXT NOT NULL DEFAULT '',
    analyst_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

INSERT INTO alerts_new (
    id, upload_id, row_number, attack_type, confidence, severity_weight,
    priority_score, priority, status, needs_review, top_features,
    source_ip, dest_ip, src_port, dst_port, protocol, flow_start,
    analyst_note, created_at
)
SELECT
    id, upload_id, row_number, attack_type, confidence, severity_weight,
    priority_score, priority,
    CASE
        WHEN status = 'Unreviewed' THEN 'New'
        WHEN status IN ('Confirmed', 'False Positive') THEN 'Resolved'
        ELSE status
    END,
    needs_review, top_features,
    source_ip, dest_ip, src_port, dst_port, protocol, flow_start,
    analyst_note, created_at
FROM alerts;

DROP TABLE alerts;
ALTER TABLE alerts_new RENAME TO alerts;

CREATE INDEX IF NOT EXISTS idx_alerts_rank
    ON alerts(priority_score DESC, confidence DESC);

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS alert_assignments (
    assignment_id TEXT PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    analyst_id TEXT NOT NULL REFERENCES users(id),
    assigned_by TEXT NOT NULL REFERENCES users(id),
    assigned_at TEXT NOT NULL,
    assignment_status TEXT NOT NULL DEFAULT 'Assigned' CHECK (
        assignment_status IN ('Assigned', 'Acknowledged', 'Investigating', 'Resolved', 'Reassigned')
    ),
    priority TEXT NOT NULL DEFAULT 'Medium' CHECK (
        priority IN ('Low', 'Medium', 'High', 'Critical')
    ),
    instructions TEXT NOT NULL DEFAULT '',
    closed_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_assignments_alert_id
    ON alert_assignments(alert_id);

CREATE INDEX IF NOT EXISTS idx_alert_assignments_analyst_id
    ON alert_assignments(analyst_id);

CREATE INDEX IF NOT EXISTS idx_alert_assignments_status
    ON alert_assignments(assignment_status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_assignments_active_alert
    ON alert_assignments(alert_id)
    WHERE closed_at IS NULL;

CREATE TABLE IF NOT EXISTS alert_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    assignment_id TEXT REFERENCES alert_assignments(assignment_id) ON DELETE SET NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status TEXT NOT NULL,
    changed_by TEXT NOT NULL REFERENCES users(id),
    changed_by_name TEXT NOT NULL,
    changed_by_role TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_status_history_alert_id
    ON alert_status_history(alert_id, id ASC);

CREATE TABLE IF NOT EXISTS alert_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    assignment_id TEXT REFERENCES alert_assignments(assignment_id) ON DELETE SET NULL,
    author_id TEXT NOT NULL REFERENCES users(id),
    author_name TEXT NOT NULL,
    author_role TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alert_notes_alert_id
    ON alert_notes(alert_id, id ASC);
