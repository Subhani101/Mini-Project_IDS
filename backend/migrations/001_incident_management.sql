-- Migration 001: Incident Management, Restricted Data Access, Audit Integrity, Notifications, and SSE Events
-- Non-destructive, idempotent schema additions.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_modification_history (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    field_name TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    changed_by TEXT NOT NULL REFERENCES users(id),
    changed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_mod_history_user ON user_modification_history(user_id, changed_at DESC);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    incident_code TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL CHECK (priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL DEFAULT 'ASSIGNED' CHECK (status IN ('ASSIGNED', 'IN_PROGRESS', 'PENDING', 'COMPLETED', 'REOPENED')),
    assigned_analyst_id TEXT REFERENCES users(id),
    assigned_at TEXT,
    due_at TEXT,
    completed_at TEXT,
    completed_by TEXT REFERENCES users(id),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_incidents_analyst_status ON incidents(assigned_analyst_id, status);
CREATE INDEX IF NOT EXISTS idx_incidents_due_at ON incidents(due_at);

CREATE TABLE IF NOT EXISTS incident_tasks (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    title TEXT NOT NULL,
    assignee_id TEXT REFERENCES users(id),
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'COMPLETED')),
    due_at TEXT,
    completed_at TEXT,
    overdue_notified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_tasks_incident ON incident_tasks(incident_id, status);

CREATE TABLE IF NOT EXISTS incident_assignments (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    from_analyst_id TEXT REFERENCES users(id),
    to_analyst_id TEXT NOT NULL REFERENCES users(id),
    assigned_by TEXT NOT NULL REFERENCES users(id),
    assigned_at TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_incident_assignments_inc ON incident_assignments(incident_id, assigned_at DESC);

CREATE TABLE IF NOT EXISTS incident_responses (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    analyst_id TEXT NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    submitted_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_responses_inc ON incident_responses(incident_id, submitted_at DESC);

CREATE TABLE IF NOT EXISTS incident_status_history (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id),
    changed_by TEXT NOT NULL REFERENCES users(id),
    previous_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_incident_status_hist_inc ON incident_status_history(incident_id, changed_at DESC);

CREATE TABLE IF NOT EXISTS analyst_activities (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    activity_type TEXT NOT NULL,
    description TEXT NOT NULL,
    incident_id TEXT REFERENCES incidents(id),
    task_id TEXT REFERENCES incident_tasks(id),
    previous_status TEXT,
    new_status TEXT,
    started_at TEXT,
    ended_at TEXT,
    duration_seconds INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_analyst_activities_user_created ON analyst_activities(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS restricted_resources (
    id TEXT PRIMARY KEY,
    resource_code TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    classification TEXT NOT NULL DEFAULT 'RESTRICTED',
    storage_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS data_access_requests (
    id TEXT PRIMARY KEY,
    analyst_id TEXT NOT NULL REFERENCES users(id),
    resource_id TEXT NOT NULL REFERENCES restricted_resources(id),
    reason TEXT NOT NULL,
    requested_duration_hours INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED', 'EXPIRED')),
    requested_at TEXT NOT NULL,
    decided_by TEXT REFERENCES users(id),
    decided_at TEXT,
    decision_reason TEXT,
    approved_from TEXT,
    expires_at TEXT,
    expiring_notified INTEGER NOT NULL DEFAULT 0,
    expired_notified INTEGER NOT NULL DEFAULT 0,
    revoked_by TEXT REFERENCES users(id),
    revoked_at TEXT,
    revocation_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_dar_analyst_status ON data_access_requests(analyst_id, status);

CREATE TABLE IF NOT EXISTS file_access_logs (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    resource_id TEXT NOT NULL REFERENCES restricted_resources(id),
    request_id TEXT REFERENCES data_access_requests(id),
    action TEXT NOT NULL CHECK (action IN ('VIEW', 'DOWNLOAD')),
    ip_address TEXT NOT NULL,
    created_at TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('ALLOWED', 'DENIED')),
    denial_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_file_access_logs_user ON file_access_logs(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    recipient_id TEXT NOT NULL REFERENCES users(id),
    type TEXT NOT NULL,
    message TEXT NOT NULL,
    related_entity_type TEXT,
    related_entity_id TEXT,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    read_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_notifications_recipient_read ON notifications(recipient_id, is_read, created_at DESC);

CREATE TABLE IF NOT EXISTS sse_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only; UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only; DELETE is forbidden');
END;
