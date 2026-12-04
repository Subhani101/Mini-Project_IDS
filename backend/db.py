"""SQLite persistence layer and initial seeding for the NIDS backend."""

import argparse
import copy
import json
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from werkzeug.security import generate_password_hash

import config

_DB_LOCK = threading.RLock()


def utc_now_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts, tz=timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target = str(db_path or config.DB_PATH)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _load_mock_json(filename: str) -> Dict[str, Any]:
    path = config.MOCK_DATA_DIR / filename
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def init_db(db_path: Optional[Path] = None) -> None:
    """Create tables if missing and seed initial data on first boot."""
    with _DB_LOCK:
        conn = get_connection(db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    username TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'Analyst',
                    job_title TEXT DEFAULT 'SOC Security Analyst',
                    shift TEXT DEFAULT 'Day Shift (08:00-16:00 UTC)',
                    station TEXT DEFAULT 'SOC-WORKSTATION',
                    gateway TEXT DEFAULT 'Campus Border Gateway (eth0)',
                    status TEXT NOT NULL DEFAULT 'Active',
                    mfa_enabled INTEGER NOT NULL DEFAULT 1,
                    mfa_secret TEXT,
                    mfa_secret_pending TEXT,
                    mfa_confirmed INTEGER NOT NULL DEFAULT 0,
                    failed_login_count INTEGER NOT NULL DEFAULT 0,
                    locked_until REAL,
                    last_totp_counter INTEGER,
                    must_change_password INTEGER NOT NULL DEFAULT 0,
                    can_download_reports INTEGER NOT NULL DEFAULT 0,
                    last_login TEXT
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    device TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    started TEXT NOT NULL,
                    last_active TEXT NOT NULL,
                    created_at REAL,
                    last_active_at REAL,
                    active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used_at REAL
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    id TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    attempted_at REAL NOT NULL,
                    success INTEGER NOT NULL DEFAULT 0,
                    kind TEXT NOT NULL DEFAULT 'login'
                );

                CREATE TABLE IF NOT EXISTS used_pending_tokens (
                    jti TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    src_port INTEGER DEFAULT 0,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER DEFAULT 0,
                    protocol TEXT NOT NULL DEFAULT 'TCP',
                    service TEXT DEFAULT '-',
                    flag TEXT DEFAULT 'SF',
                    category TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    subtype TEXT DEFAULT '',
                    rule TEXT DEFAULT '',
                    rule_version TEXT DEFAULT '1.0',
                    detection_method TEXT NOT NULL DEFAULT 'rule',
                    evidence TEXT DEFAULT '',
                    evidence_items_json TEXT DEFAULT '[]',
                    traffic_stats_json TEXT DEFAULT '{}',
                    confidence REAL DEFAULT 0.0,
                    severity TEXT DEFAULT 'Medium',
                    severity_weight REAL DEFAULT 2.0,
                    priority_score REAL DEFAULT 0.0,
                    priority TEXT NOT NULL DEFAULT 'Medium',
                    priority_reasons_json TEXT DEFAULT '[]',
                    recommended_steps_json TEXT DEFAULT '[]',
                    related_ids_json TEXT DEFAULT '[]',
                    explanation_method TEXT DEFAULT 'Rule-based',
                    explanation_json TEXT DEFAULT '[]',
                    times_seen INTEGER NOT NULL DEFAULT 1,
                    first_seen TEXT,
                    last_seen TEXT,
                    review_status TEXT NOT NULL DEFAULT 'Unreviewed',
                    analyst_note TEXT DEFAULT '',
                    source TEXT NOT NULL DEFAULT 'live',
                    is_demo INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    action TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    alert_id TEXT DEFAULT '',
                    attack_type TEXT DEFAULT 'DoS',
                    severity TEXT DEFAULT 'High',
                    status TEXT DEFAULT 'Triage',
                    assignee TEXT DEFAULT 'Analyst 01',
                    src_ip TEXT DEFAULT '',
                    dst_ip TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    timeline_json TEXT DEFAULT '[]'
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT DEFAULT '',
                    severity TEXT DEFAULT 'Low',
                    ip TEXT DEFAULT '127.0.0.1'
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    type TEXT NOT NULL,
                    range_label TEXT NOT NULL,
                    format TEXT NOT NULL DEFAULT 'CSV',
                    size TEXT NOT NULL DEFAULT '12 KB',
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sensors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    interface TEXT NOT NULL,
                    gateway TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Online',
                    last_seen TEXT NOT NULL,
                    packets_per_sec INTEGER NOT NULL DEFAULT 0,
                    capturing INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS kv_store (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS known_hosts (
                    id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    role TEXT NOT NULL,
                    allowed_ports TEXT DEFAULT '',
                    is_monitor INTEGER NOT NULL DEFAULT 0,
                    last_seen TEXT,
                    packets_seen INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS observation_gaps (
                    id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    reason TEXT NOT NULL,
                    expected_flow TEXT DEFAULT '',
                    explanation TEXT NOT NULL
                );
                """
            )
            _migrate_schema(conn)
            _seed_if_empty(conn)
            conn.commit()
        finally:
            conn.close()


def _get_table_columns(conn: sqlite3.Connection, table_name: str) -> set:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {row["name"] for row in rows}


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Idempotently add new columns to existing SQLite tables without losing data."""
    user_cols = _get_table_columns(conn, "users")
    user_migrations = [
        ("mfa_secret", "TEXT"),
        ("mfa_secret_pending", "TEXT"),
        ("mfa_confirmed", "INTEGER NOT NULL DEFAULT 0"),
        ("failed_login_count", "INTEGER NOT NULL DEFAULT 0"),
        ("locked_until", "REAL"),
        ("last_totp_counter", "INTEGER"),
        ("must_change_password", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col_name, col_def in user_migrations:
        if col_name not in user_cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_def}")

    session_cols = _get_table_columns(conn, "sessions")
    session_migrations = [
        ("created_at", "REAL"),
        ("last_active_at", "REAL"),
    ]
    for col_name, col_def in session_migrations:
        if col_name not in session_cols:
            conn.execute(f"ALTER TABLE sessions ADD COLUMN {col_name} {col_def}")

    now = time.time()
    conn.execute(
        "UPDATE sessions SET created_at = ? WHERE created_at IS NULL",
        (now,),
    )
    conn.execute(
        "UPDATE sessions SET last_active_at = ? WHERE last_active_at IS NULL",
        (now,),
    )
    conn.execute(
        "UPDATE sessions SET last_active = ? WHERE last_active = 'Active now'",
        (utc_now_iso(now),),
    )

    alert_cols = _get_table_columns(conn, "alerts")
    if "timestamp" not in alert_cols and conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0:
        conn.execute("DROP TABLE alerts")
        conn.execute(
            """
            CREATE TABLE alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                src_port INTEGER DEFAULT 0,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER DEFAULT 0,
                protocol TEXT NOT NULL DEFAULT 'TCP',
                service TEXT DEFAULT '-',
                flag TEXT DEFAULT 'SF',
                category TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                subtype TEXT DEFAULT '',
                rule TEXT DEFAULT '',
                rule_version TEXT DEFAULT '1.0',
                detection_method TEXT NOT NULL DEFAULT 'rule',
                evidence TEXT DEFAULT '',
                evidence_items_json TEXT DEFAULT '[]',
                traffic_stats_json TEXT DEFAULT '{}',
                confidence REAL DEFAULT 0.0,
                severity TEXT DEFAULT 'Medium',
                severity_weight REAL DEFAULT 2.0,
                priority_score REAL DEFAULT 0.0,
                priority TEXT NOT NULL DEFAULT 'Medium',
                priority_reasons_json TEXT DEFAULT '[]',
                recommended_steps_json TEXT DEFAULT '[]',
                related_ids_json TEXT DEFAULT '[]',
                explanation_method TEXT DEFAULT 'Rule-based',
                explanation_json TEXT DEFAULT '[]',
                times_seen INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT,
                last_seen TEXT,
                review_status TEXT NOT NULL DEFAULT 'Unreviewed',
                analyst_note TEXT DEFAULT '',
                source TEXT NOT NULL DEFAULT 'live',
                is_demo INTEGER NOT NULL DEFAULT 0
            )
            """
        )


def _seed_if_empty(conn: sqlite3.Connection) -> None:
    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if user_count == 0:
        users_doc = _load_mock_json("users.json")
        users = users_doc.get("users") or [
            {
                "id": "usr-001",
                "name": "Administrator",
                "username": "admin",
                "email": "admin@campus.edu",
                "password": "admin2026",
                "role": "Admin",
                "jobTitle": "Lead NIDS Administrator",
                "shift": "On-Call / Core Hours",
                "station": "SOC-ADMIN-01",
                "gateway": "Campus Border Gateway (eth0)",
                "status": "Active",
                "mfaEnabled": True,
                "canDownloadReports": True,
                "lastLogin": "2026-11-27 09:02 UTC",
            },
            {
                "id": "usr-002",
                "name": "Analyst 01",
                "username": "analyst01",
                "email": "analyst01@campus.edu",
                "password": "nids2026",
                "role": "Analyst",
                "jobTitle": "SOC Security Analyst",
                "shift": "Day Shift (08:00-16:00 UTC)",
                "station": "SOC-ANALYST-01",
                "gateway": "Campus Border Gateway (eth0)",
                "status": "Active",
                "mfaEnabled": True,
                "canDownloadReports": False,
                "lastLogin": "2026-11-27 08:14 UTC",
            },
        ]
        for u in users:
            conn.execute(
                """
                INSERT INTO users (
                    id, name, username, email, password_hash, role, job_title,
                    shift, station, gateway, status, mfa_enabled, can_download_reports, last_login
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    u["id"],
                    u["name"],
                    u.get("username") or u["email"].split("@")[0],
                    u["email"].lower(),
                    generate_password_hash(u.get("password") or "nids2026"),
                    u.get("role", "Analyst"),
                    u.get("jobTitle", "SOC Security Analyst"),
                    u.get("shift", "Day Shift (08:00-16:00 UTC)"),
                    u.get("station", "SOC-WORKSTATION"),
                    u.get("gateway", "Campus Border Gateway (eth0)"),
                    u.get("status", "Active"),
                    1 if u.get("mfaEnabled", True) else 0,
                    1 if u.get("canDownloadReports", u.get("role") == "Admin") else 0,
                    u.get("lastLogin"),
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0:
        alerts_doc = _load_mock_json("alerts.json")
        for a in (alerts_doc.get("alerts") or [])[:50]:
            prio = a.get("priority_label") or "Medium"
            sev = "High" if prio == "High" else ("Low" if prio == "Low" else "Medium")
            conn.execute(
                """
                INSERT INTO alerts (
                    id, timestamp, src_ip, src_port, dst_ip, dst_port, protocol, service, flag,
                    category, attack_type, subtype, rule, detection_method, evidence,
                    evidence_items_json, traffic_stats_json, confidence, severity, severity_weight,
                    priority_score, priority, priority_reasons_json, recommended_steps_json,
                    explanation_method, explanation_json, times_seen, first_seen, last_seen,
                    review_status, source, is_demo
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    a["id"],
                    a.get("timestamp", utc_now_iso()),
                    a.get("src_ip", "0.0.0.0"),
                    int(a.get("src_port", 0)),
                    a.get("dst_ip", "0.0.0.0"),
                    int(a.get("dst_port", 0)),
                    str(a.get("protocol_type") or a.get("protocol") or "TCP").upper(),
                    a.get("service", "-"),
                    a.get("flag", "SF"),
                    a.get("attack_type", "Suspicious"),
                    a.get("attack_type", "DoS"),
                    a.get("subtype", ""),
                    a.get("rule", "nsl_kdd_sample"),
                    "future_ml" if a.get("model") else "rule",
                    f"Sample dataset record ({a.get('attack_type', 'Anomaly')}, count={a.get('count', 1)})",
                    json.dumps(
                        [
                            {
                                "metric": "connection_count",
                                "observed": a.get("count", 1),
                                "threshold": 20,
                                "baseline": 3,
                            }
                        ]
                    ),
                    json.dumps(
                        {
                            "packets": a.get("count", 1),
                            "bytes": int(a.get("src_bytes", 0)) + int(a.get("dst_bytes", 0)),
                            "duration_s": a.get("duration", 0),
                            "rate_bps": 0,
                            "tcp_flags": {a.get("flag", "SF"): 1},
                        }
                    ),
                    float(a.get("confidence", 0.75)),
                    sev,
                    float(a.get("severity_weight", 2.0)),
                    float(a.get("priority", 1.5)),
                    prio,
                    json.dumps(
                        [
                            {"factor": "Severity weight", "points": float(a.get("severity_weight", 2.0))},
                            {"factor": "Model confidence", "points": round(float(a.get("confidence", 0.75)), 2)},
                        ]
                    ),
                    json.dumps(
                        [
                            "Verify whether the source IP belongs to an authorized lab host.",
                            "Inspect recent flows between source and destination hosts.",
                            "Confirm or mark as false positive after verification.",
                        ]
                    ),
                    a.get("explanation_method", "TreeSHAP"),
                    json.dumps(a.get("explanation", [])),
                    1,
                    a.get("timestamp", utc_now_iso()),
                    a.get("timestamp", utc_now_iso()),
                    a.get("status", "Unreviewed"),
                    "simulation",
                    0,
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 0:
        for r in (_load_mock_json("rules.json").get("rules") or []):
            conn.execute(
                "INSERT INTO rules (id, name, pattern, action, created_by, created_at, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    r["id"],
                    r["name"],
                    r["pattern"],
                    r["action"],
                    r.get("createdBy", "Administrator"),
                    r.get("createdAt", utc_now_iso()),
                    1 if r.get("enabled", True) else 0,
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0:
        for inc in (_load_mock_json("incidents.json").get("incidents") or []):
            conn.execute(
                """
                INSERT INTO incidents (id, title, alert_id, attack_type, severity, status, assignee, src_ip, dst_ip, created_at, timeline_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc["id"],
                    inc["title"],
                    inc.get("alertId", ""),
                    inc.get("attackType", "DoS"),
                    inc.get("severity", "High"),
                    inc.get("status", "Triage"),
                    inc.get("assignee", "Analyst 01"),
                    inc.get("srcIp", ""),
                    inc.get("dstIp", ""),
                    inc.get("createdAt", utc_now_iso()),
                    json.dumps(inc.get("timeline", [])),
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] == 0:
        for aud in (_load_mock_json("audit.json").get("audit") or [])[:30]:
            conn.execute(
                "INSERT INTO audit_logs (id, timestamp, actor, role, action, target, details, severity, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    aud["id"],
                    aud["timestamp"],
                    aud["actor"],
                    aud["role"],
                    aud["action"],
                    aud["target"],
                    aud.get("details", ""),
                    aud.get("severity", "Low"),
                    aud.get("ip", "127.0.0.1"),
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 0:
        for rpt in (_load_mock_json("reports.json").get("reports") or []):
            conn.execute(
                "INSERT INTO reports (id, title, type, range_label, format, size, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rpt["id"],
                    rpt["title"],
                    rpt["type"],
                    rpt.get("range", "Last 7 days"),
                    rpt.get("format", "CSV"),
                    rpt.get("size", "420 KB"),
                    rpt["createdAt"],
                    rpt.get("createdBy", "Administrator"),
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM sensors").fetchone()[0] == 0:
        for sn in (_load_mock_json("sensors.json").get("sensors") or []):
            conn.execute(
                "INSERT INTO sensors (id, name, interface, gateway, status, last_seen, packets_per_sec, capturing) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sn["id"],
                    sn["name"],
                    sn["interface"],
                    sn["gateway"],
                    sn["status"],
                    sn["lastSeen"],
                    int(sn.get("packetsPerSec", 0)),
                    1 if sn.get("capturing") else 0,
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM known_hosts").fetchone()[0] == 0:
        for h in config.DEFAULT_KNOWN_HOSTS:
            conn.execute(
                "INSERT INTO known_hosts (id, label, ip, role, allowed_ports, is_monitor, last_seen, packets_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    h["id"],
                    h["label"],
                    h["ip"],
                    h["role"],
                    h["allowed_ports"],
                    1 if h["is_monitor"] else 0,
                    None,
                    0,
                ),
            )

    if conn.execute("SELECT COUNT(*) FROM kv_store WHERE key = 'monitor_settings'").fetchone()[0] == 0:
        set_kv(conn, "monitor_settings", copy.deepcopy(config.DEFAULT_MONITOR_SETTINGS))

    if conn.execute("SELECT COUNT(*) FROM kv_store WHERE key = 'system_settings'").fetchone()[0] == 0:
        set_kv(
            conn,
            "system_settings",
            {
                "gatewayName": "Campus Border Gateway",
                "interfaceName": "eth0",
                "autoQuarantineHigh": False,
                "retentionDays": 30,
                "alertThreshold": 0.75,
                "mediumThreshold": 0.45,
                "replaySpeed": 20,
            },
        )

    if conn.execute("SELECT COUNT(*) FROM kv_store WHERE key = 'active_model_id'").fetchone()[0] == 0:
        set_kv(conn, "active_model_id", "ensemble")

    if conn.execute("SELECT COUNT(*) FROM observation_gaps").fetchone()[0] == 0:
        conn.execute(
            """
            INSERT INTO observation_gaps (id, started_at, ended_at, reason, expected_flow, explanation)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "GAP-001",
                utc_now_iso(),
                None,
                "Initial startup",
                "Lab subnet traffic",
                "Monitoring has not started yet. Start monitoring to observe interface traffic.",
            ),
        )


def get_kv(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    row = conn.execute("SELECT value_json FROM kv_store WHERE key = ?", (key,)).fetchone()
    if not row:
        return default
    return json.loads(row["value_json"])


def set_kv(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO kv_store (key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
        (key, json.dumps(value)),
    )


def add_audit_log(
    conn: sqlite3.Connection,
    actor: str,
    role: str,
    action: str,
    target: str,
    details: str = "",
    severity: str = "Low",
    ip: str = "127.0.0.1",
) -> None:
    audit_id = f"AUD-{secrets.token_hex(4).upper()}"
    conn.execute(
        """
        INSERT INTO audit_logs (id, timestamp, actor, role, action, target, details, severity, ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (audit_id, utc_now_iso(), actor, role, action, target, details, severity, ip),
    )


def _avatar_initials(name: str) -> str:
    parts = [p for p in str(name or "").strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    if parts:
        return parts[0][:2].upper()
    return "U"


def row_to_user_dict(row: sqlite3.Row) -> Dict[str, Any]:
    keys = row.keys()
    mfa_enabled = bool(row["mfa_enabled"])
    mfa_confirmed = bool(row["mfa_confirmed"]) if "mfa_confirmed" in keys else False
    must_change = bool(row["must_change_password"]) if "must_change_password" in keys else False
    return {
        "id": row["id"],
        "name": row["name"],
        "username": row["username"],
        "email": row["email"],
        "role": row["role"],
        "jobTitle": row["job_title"],
        "shift": row["shift"],
        "station": row["station"],
        "gateway": row["gateway"],
        "status": row["status"],
        "avatarInitials": _avatar_initials(row["name"]),
        "mfaEnabled": mfa_enabled,
        "mfaConfirmed": mfa_confirmed,
        "mfa": "OTP" if (mfa_enabled and mfa_confirmed) else ("Pending" if mfa_enabled else "Disabled"),
        "mustChangePassword": must_change,
        "canDownloadReports": bool(row["can_download_reports"]) or row["role"] == "Admin",
        "lastLogin": row["last_login"],
    }


def row_to_alert_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "timestamp": row["timestamp"],
        "src_ip": row["src_ip"],
        "src_port": row["src_port"],
        "dst_ip": row["dst_ip"],
        "dst_port": row["dst_port"],
        "protocol": row["protocol"],
        "protocol_type": row["protocol"].lower(),
        "service": row["service"],
        "flag": row["flag"],
        "category": row["category"],
        "attack_type": row["attack_type"],
        "subtype": row["subtype"],
        "rule": row["rule"],
        "rule_version": row["rule_version"],
        "detection_method": row["detection_method"],
        "evidence": row["evidence"],
        "evidence_items": json.loads(row["evidence_items_json"] or "[]"),
        "traffic_stats": json.loads(row["traffic_stats_json"] or "{}"),
        "confidence": row["confidence"],
        "severity": row["severity"],
        "severity_weight": row["severity_weight"],
        "priority_score": row["priority_score"],
        "priority": row["priority"],
        "priority_label": row["priority"],
        "priority_reasons": json.loads(row["priority_reasons_json"] or "[]"),
        "recommended_steps": json.loads(row["recommended_steps_json"] or "[]"),
        "related_ids": json.loads(row["related_ids_json"] or "[]"),
        "explanation_method": row["explanation_method"],
        "explanation": json.loads(row["explanation_json"] or "[]"),
        "times_seen": row["times_seen"],
        "first_seen": row["first_seen"] or row["timestamp"],
        "last_seen": row["last_seen"] or row["timestamp"],
        "review_status": row["review_status"],
        "status": row["review_status"],
        "analyst_note": row["analyst_note"],
        "source": row["source"],
        "is_demo": bool(row["is_demo"]),
    }


# ── Auth & Session Repository Helpers ──

def get_user_by_email(conn: sqlite3.Connection, email: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM users WHERE lower(email) = ?",
        (email.strip().lower(),),
    ).fetchone()


def get_user_by_id(conn: sqlite3.Connection, user_id: str) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def count_recent_ip_attempts(
    conn: sqlite3.Connection, ip: str, window_seconds: int, now: float, kind: str = "login"
) -> tuple:
    cutoff = now - window_seconds
    rows = conn.execute(
        "SELECT attempted_at FROM login_attempts WHERE ip = ? AND kind = ? AND attempted_at >= ? ORDER BY attempted_at ASC",
        (ip, kind, cutoff),
    ).fetchall()
    oldest = float(rows[0]["attempted_at"]) if rows else None
    return len(rows), oldest


def record_ip_attempt(
    conn: sqlite3.Connection, ip: str, now: float, success: int = 0, kind: str = "login"
) -> str:
    attempt_id = f"ATT-{secrets.token_hex(8)}"
    conn.execute(
        "INSERT INTO login_attempts (id, ip, attempted_at, success, kind) VALUES (?, ?, ?, ?, ?)",
        (attempt_id, ip, now, success, kind),
    )
    return attempt_id


def mark_ip_attempt_success(conn: sqlite3.Connection, attempt_id: str) -> None:
    conn.execute("UPDATE login_attempts SET success = 1 WHERE id = ?", (attempt_id,))


def increment_failed_login(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    now: float,
    threshold: int,
    lockout_seconds: int,
) -> bool:
    """Increment failed_login_count; return True if account became locked."""
    new_count = int(row["failed_login_count"] or 0) + 1
    if new_count >= threshold:
        conn.execute(
            "UPDATE users SET failed_login_count = 0, locked_until = ? WHERE id = ?",
            (now + lockout_seconds, row["id"]),
        )
        return True
    conn.execute(
        "UPDATE users SET failed_login_count = ? WHERE id = ?",
        (new_count, row["id"]),
    )
    return False


def reset_login_failures(conn: sqlite3.Connection, user_id: str) -> None:
    conn.execute(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )


def is_pending_jti_used(conn: sqlite3.Connection, jti: str) -> bool:
    row = conn.execute(
        "SELECT jti FROM used_pending_tokens WHERE jti = ?",
        (jti,),
    ).fetchone()
    return row is not None


def mark_pending_jti_used(conn: sqlite3.Connection, jti: str, expires_at: float, now: float) -> None:
    conn.execute("DELETE FROM used_pending_tokens WHERE expires_at < ?", (now,))
    conn.execute(
        "INSERT INTO used_pending_tokens (jti, expires_at) VALUES (?, ?)",
        (jti, expires_at),
    )


def create_session(
    conn: sqlite3.Connection,
    session_id: str,
    user_id: str,
    device: str,
    ip: str,
    now: float,
) -> None:
    now_iso = utc_now_iso(now)
    conn.execute(
        """
        INSERT INTO sessions (id, user_id, device, ip, started, last_active, created_at, last_active_at, active)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
        """,
        (session_id, user_id, device, ip, now_iso, now_iso, now, now),
    )


def get_session(conn: sqlite3.Connection, session_id: str, user_id: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sessions WHERE id = ? AND user_id = ?",
        (session_id, user_id),
    ).fetchone()


def touch_session(conn: sqlite3.Connection, session_id: str, now: float) -> None:
    conn.execute(
        "UPDATE sessions SET last_active_at = ?, last_active = ? WHERE id = ?",
        (now, utc_now_iso(now), session_id),
    )


def deactivate_session(conn: sqlite3.Connection, session_id: str) -> None:
    conn.execute("UPDATE sessions SET active = 0 WHERE id = ?", (session_id,))


def deactivate_user_sessions(
    conn: sqlite3.Connection, user_id: str, except_session_id: Optional[str] = None
) -> int:
    if except_session_id:
        cur = conn.execute(
            "UPDATE sessions SET active = 0 WHERE user_id = ? AND id != ? AND active = 1",
            (user_id, except_session_id),
        )
    else:
        cur = conn.execute(
            "UPDATE sessions SET active = 0 WHERE user_id = ? AND active = 1",
            (user_id,),
        )
    return cur.rowcount


def list_active_sessions(conn: sqlite3.Connection, user_id: str) -> List[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM sessions WHERE user_id = ? AND active = 1 ORDER BY created_at DESC",
        (user_id,),
    ).fetchall()


def create_password_reset_token(
    conn: sqlite3.Connection, token_hash: str, user_id: str, expires_at: float
) -> None:
    conn.execute(
        "DELETE FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    )
    conn.execute(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at, used_at) VALUES (?, ?, ?, NULL)",
        (token_hash, user_id, expires_at),
    )


def get_password_reset_token(conn: sqlite3.Connection, token_hash: str) -> Optional[sqlite3.Row]:
    return conn.execute(
        """
        SELECT prt.token_hash, prt.user_id, prt.expires_at, prt.used_at, u.email, u.name, u.role, u.status
        FROM password_reset_tokens prt
        JOIN users u ON u.id = prt.user_id
        WHERE prt.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()


def mark_reset_token_used(conn: sqlite3.Connection, token_hash: str, now: float) -> None:
    conn.execute(
        "UPDATE password_reset_tokens SET used_at = ? WHERE token_hash = ?",
        (now, token_hash),
    )


def create_admin_cli(name: str, email: str, password: str) -> str:
    """Create an Admin account from the CLI seed command."""
    init_db()
    norm_email = email.strip().lower()
    if len(password) < 8 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        raise ValueError("Password must be at least 8 characters and contain at least one letter and one number.")
    conn = get_connection()
    try:
        if get_user_by_email(conn, norm_email):
            raise ValueError(f"User with email '{norm_email}' already exists.")
        uid = f"usr-{secrets.token_hex(4)}"
        conn.execute(
            """
            INSERT INTO users (
                id, name, username, email, password_hash, role, job_title,
                shift, station, gateway, status, mfa_enabled, mfa_confirmed, can_download_reports
            ) VALUES (?, ?, ?, ?, ?, 'Admin', 'Lead NIDS Administrator', 'On-Call / Core Hours', 'SOC-ADMIN', 'Campus Border Gateway (eth0)', 'Active', 1, 0, 1)
            """,
            (uid, name.strip(), norm_email.split("@")[0], norm_email, generate_password_hash(password)),
        )
        add_audit_log(conn, "CLI", "System", "USER_CREATED", norm_email, "Admin created via CLI seed command")
        conn.commit()
        return uid
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NIDS database management CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    ca = sub.add_parser("create-admin", help="Create an Admin user account")
    ca.add_argument("--name", required=True, help="Full name of the administrator")
    ca.add_argument("--email", required=True, help="Email address")
    ca.add_argument("--password", required=True, help="Initial password (min 8 chars, letter + number)")
    args = parser.parse_args()
    if args.command == "create-admin":
        user_id = create_admin_cli(args.name, args.email, args.password)
        print(f"Created Admin user {args.email} (id={user_id})")
