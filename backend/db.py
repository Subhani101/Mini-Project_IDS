"""SQLite persistence layer and initial seeding for the NIDS backend."""

import copy
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from werkzeug.security import generate_password_hash

import config

_DB_LOCK = threading.RLock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
                    active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS reset_tokens (
                    token TEXT PRIMARY KEY,
                    email TEXT NOT NULL,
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
            _seed_if_empty(conn)
            conn.commit()
        finally:
            conn.close()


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
    count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    audit_id = f"AUD-{961 + count}"
    conn.execute(
        """
        INSERT INTO audit_logs (id, timestamp, actor, role, action, target, details, severity, ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (audit_id, utc_now_iso(), actor, role, action, target, details, severity, ip),
    )


def row_to_user_dict(row: sqlite3.Row) -> Dict[str, Any]:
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
        "mfaEnabled": bool(row["mfa_enabled"]),
        "mfa": "OTP" if row["mfa_enabled"] else "Disabled",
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
