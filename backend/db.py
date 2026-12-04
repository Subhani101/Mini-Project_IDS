"""SQLite persistence layer for NIDS Priority, Alerts, Settings, and Monitoring State."""

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from werkzeug.security import generate_password_hash

import config
import priority

_DB_LOCK = threading.RLock()
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    target = str(db_path or config.DB_PATH)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Optional[Path] = None) -> None:
    """Create tables from backend/schema.sql and seed minimal non-mock defaults."""
    with _DB_LOCK:
        conn = get_connection(db_path)
        try:
            # If an older pre-refactor DB exists without priority_score/needs_review, recreate cleanly.
            cols = [r["name"] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()]
            if cols and ("needs_review" not in cols or "top_features" not in cols):
                conn.execute("DROP TABLE IF EXISTS alerts")

            schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
            conn.executescript(schema_sql)
            _seed_defaults(conn)
            conn.commit()
        finally:
            conn.close()


def _seed_defaults(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'medium_threshold'").fetchone()[0] == 0:
        set_setting(conn, "medium_threshold", str(priority.DEFAULT_MEDIUM_THRESHOLD))
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'high_threshold'").fetchone()[0] == 0:
        set_setting(conn, "high_threshold", str(priority.DEFAULT_HIGH_THRESHOLD))
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'monitor_interface'").fetchone()[0] == 0:
        set_setting(conn, "monitor_interface", "")
    if conn.execute("SELECT COUNT(*) FROM settings WHERE key = 'allowed_count'").fetchone()[0] == 0:
        set_setting(conn, "allowed_count", "0")

    if conn.execute("SELECT COUNT(*) FROM monitor_state WHERE id = 1").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO monitor_state (id, interface, status, scope, started_at) VALUES (1, '', 'stopped', 'local_host_only', NULL)"
        )

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        defaults = [
            ("usr-001", "Administrator", "admin", "admin@campus.edu", "admin2026", "Admin", "Lead NIDS Administrator", 1),
            ("usr-002", "Analyst 01", "analyst01", "analyst01@campus.edu", "nids2026", "Analyst", "SOC Security Analyst", 0),
        ]
        for uid, name, uname, email, pwd, role, job, can_dl in defaults:
            conn.execute(
                """
                INSERT INTO users (id, name, username, email, password_hash, role, job_title, status, mfa_enabled, can_download_reports)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'Active', 1, ?)
                """,
                (uid, name, uname, email, generate_password_hash(pwd), role, job, can_dl),
            )


def get_setting(conn: sqlite3.Connection, key: str, default: Optional[str] = None) -> Optional[str]:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def get_thresholds(conn: sqlite3.Connection) -> Tuple[float, float]:
    med = float(get_setting(conn, "medium_threshold", str(priority.DEFAULT_MEDIUM_THRESHOLD)))
    high = float(get_setting(conn, "high_threshold", str(priority.DEFAULT_HIGH_THRESHOLD)))
    return priority.validate_thresholds(med, high)


def increment_allowed_count(conn: sqlite3.Connection, delta: int) -> int:
    if delta <= 0:
        return int(get_setting(conn, "allowed_count", "0") or 0)
    cur = int(get_setting(conn, "allowed_count", "0") or 0)
    new_val = cur + delta
    set_setting(conn, "allowed_count", str(new_val))
    return new_val


def insert_alerts(conn: sqlite3.Connection, alert_dicts: Iterable[Dict[str, Any]]) -> List[int]:
    inserted_ids: List[int] = []
    now_iso = utc_now_iso()
    for a in alert_dicts:
        cur = conn.execute(
            """
            INSERT INTO alerts (
                upload_id, row_number, attack_type, confidence, severity_weight,
                priority_score, priority, status, needs_review, top_features,
                source_ip, dest_ip, src_port, dst_port, protocol, flow_start, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                a.get("upload_id", ""),
                int(a.get("row_number", 0)),
                a["attack_type"],
                float(a["confidence"]),
                float(a["severity_weight"]),
                float(a["priority_score"]),
                a["priority"],
                a.get("status", "Unreviewed"),
                1 if a.get("needs_review", True) else 0,
                json.dumps(a.get("top_features", [])),
                a.get("source_ip", ""),
                a.get("dest_ip", ""),
                int(a.get("src_port", 0)),
                int(a.get("dst_port", 0)),
                a.get("protocol", "TCP"),
                a.get("flow_start", now_iso),
                now_iso,
            ),
        )
        inserted_ids.append(int(cur.lastrowid))
    return inserted_ids


def add_audit_log(*args: Any, **kwargs: Any) -> None:
    """No-op stub: audit logging is out of scope for backend-priority-alerts."""
    return None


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
    top_feats = json.loads(row["top_features"] or "[]")
    return {
        "id": row["id"],
        "upload_id": row["upload_id"],
        "row_number": row["row_number"],
        "attack_type": row["attack_type"],
        "confidence": row["confidence"],
        "severity_weight": row["severity_weight"],
        "priority_score": row["priority_score"],
        "priority": row["priority"],
        "status": row["status"],
        "needs_review": bool(row["needs_review"]),
        "top_features": top_feats,
        "source_ip": row["source_ip"],
        "dest_ip": row["dest_ip"],
        "src_port": row["src_port"],
        "dst_port": row["dst_port"],
        "protocol": row["protocol"],
        "flow_start": row["flow_start"],
        "analyst_note": row["analyst_note"],
        "created_at": row["created_at"],
        "timestamp": row["created_at"],
    }
