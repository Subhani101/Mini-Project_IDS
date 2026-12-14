"""Admin Analyst Management, Session Monitoring, Audit Integrity, SSE Dashboard, and Exports."""

import json
import secrets
import time
import uuid
from typing import Any, Dict, List

from flask import Blueprint, Response, g, jsonify, request, stream_with_context

import auth
import config
import db
import nids_security
from monitor_service import monitor_service

admin_bp = Blueprint("admin", __name__, url_prefix="/api/v1/admin")


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _parse_ua(ua: str) -> Dict[str, str]:
    s = str(ua or "")
    browser = "Unknown"
    if "Edg/" in s:
        browser = "Edge"
    elif "Chrome/" in s:
        browser = "Chrome"
    elif "Firefox/" in s:
        browser = "Firefox"
    elif "Safari/" in s:
        browser = "Safari"
    elif s:
        browser = s[:40]
    device = "Desktop"
    if "Mobile" in s or "Android" in s or "iPhone" in s:
        device = "Mobile"
    elif "Windows" in s:
        device = "Windows"
    elif "Mac" in s:
        device = "macOS"
    elif "Linux" in s:
        device = "Linux"
    return {"browser": browser, "device": device}


def _is_user_online(conn, user_id: str, now: float) -> bool:
    cutoff = now - 90.0
    row = conn.execute(
        """
        SELECT 1 FROM sessions
        WHERE user_id = ? AND active = 1 AND COALESCE(status, 'ACTIVE') = 'ACTIVE'
          AND last_active_at >= ?
        LIMIT 1
        """,
        (user_id, cutoff),
    ).fetchone()
    return row is not None


def _compute_analyst_stats(conn, user_id: str) -> Dict[str, int]:
    now_iso = db.utc_now_iso()
    assigned = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE assigned_analyst_id = ?", (user_id,)
    ).fetchone()[0]
    handled = conn.execute(
        """
        SELECT COUNT(DISTINCT i.id) FROM incidents i
        WHERE i.assigned_analyst_id = ?
           OR EXISTS (SELECT 1 FROM incident_responses r WHERE r.incident_id = i.id AND r.analyst_id = ?)
           OR EXISTS (SELECT 1 FROM incident_status_history h WHERE h.incident_id = i.id AND h.changed_by = ?)
           OR EXISTS (SELECT 1 FROM incident_tasks t WHERE t.incident_id = i.id AND t.assignee_id = ? AND t.status = 'COMPLETED')
        """,
        (user_id, user_id, user_id, user_id),
    ).fetchone()[0]
    completed = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE status = 'COMPLETED' AND (completed_by = ? OR (completed_by IS NULL AND assigned_analyst_id = ?))",
        (user_id, user_id),
    ).fetchone()[0]
    pending = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE assigned_analyst_id = ? AND status = 'PENDING'",
        (user_id,),
    ).fetchone()[0]
    in_progress = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE assigned_analyst_id = ? AND status = 'IN_PROGRESS'",
        (user_id,),
    ).fetchone()[0]
    overdue = conn.execute(
        "SELECT COUNT(*) FROM incidents WHERE assigned_analyst_id = ? AND due_at IS NOT NULL AND due_at < ? AND status != 'COMPLETED'",
        (user_id, now_iso),
    ).fetchone()[0]
    responses_submitted = conn.execute(
        "SELECT COUNT(*) FROM incident_responses WHERE analyst_id = ?", (user_id,)
    ).fetchone()[0]
    tasks_assigned = conn.execute(
        "SELECT COUNT(*) FROM incident_tasks WHERE assignee_id = ?", (user_id,)
    ).fetchone()[0]
    tasks_completed = conn.execute(
        "SELECT COUNT(*) FROM incident_tasks WHERE assignee_id = ? AND status = 'COMPLETED'",
        (user_id,),
    ).fetchone()[0]
    tasks_pending = conn.execute(
        "SELECT COUNT(*) FROM incident_tasks WHERE assignee_id = ? AND status = 'PENDING'",
        (user_id,),
    ).fetchone()[0]

    return {
        "incidentsAssigned": assigned,
        "incidentsHandled": handled,
        "incidentsCompleted": completed,
        "incidentsPending": pending,
        "incidentsInProgress": in_progress,
        "incidentsOverdue": overdue,
        "responsesSubmitted": responses_submitted,
        "tasksAssigned": tasks_assigned,
        "tasksCompleted": tasks_completed,
        "tasksPending": tasks_pending,
    }


@admin_bp.post("/analysts")
@auth.require_admin
def create_analyst():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("fullName") or data.get("full_name") or data.get("name") or "").strip()
    analyst_id = str(data.get("analystId") or data.get("analyst_id") or "").strip()
    username = str(data.get("username") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")
    confirm_password = str(data.get("confirmPassword") or data.get("confirm_password") or "")
    raw_status = str(data.get("status") or "ACTIVE").strip().upper()
    status = "Inactive" if raw_status in ("INACTIVE", "DISABLED") else "Active"

    if not full_name or not analyst_id or not username or not email or not password:
        return jsonify({"error": "fullName, analystId, username, email, and password are required."}), 400
    if confirm_password and password != confirm_password:
        return jsonify({"error": "Password and confirmPassword do not match."}), 400

    pwd_err = nids_security.validate_strong_password(password, username=username, email=email)
    if pwd_err:
        return jsonify({"error": pwd_err}), 400

    conn = db.get_connection()
    try:
        conflicts: Dict[str, str] = {}
        if conn.execute("SELECT 1 FROM users WHERE lower(username) = ?", (username.lower(),)).fetchone():
            conflicts["username"] = "Username already exists."
        if conn.execute("SELECT 1 FROM users WHERE lower(email) = ?", (email.lower(),)).fetchone():
            conflicts["email"] = "Email already exists."
        if conn.execute("SELECT 1 FROM users WHERE lower(analyst_id) = ?", (analyst_id.lower(),)).fetchone():
            conflicts["analystId"] = "Analyst ID already exists."
        if conflicts:
            return jsonify({"error": " ".join(conflicts.values()), "fields": conflicts}), 409

        uid = str(uuid.uuid4())
        now_iso = db.utc_now_iso()
        conn.execute(
            """
            INSERT INTO users (
                id, name, username, email, password_hash, role, analyst_id,
                job_title, status, mfa_enabled, mfa_confirmed, can_download_reports,
                must_change_password, created_at, updated_at, created_by
            ) VALUES (?, ?, ?, ?, ?, 'Analyst', ?, 'SOC Security Analyst', ?, 1, 0, 0, 1, ?, ?, ?)
            """,
            (
                uid,
                full_name,
                username,
                email,
                nids_security.hash_password(password),
                analyst_id,
                status,
                now_iso,
                now_iso,
                g.current_user["id"],
            ),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "USER_CREATED",
            email,
            f"Created Analyst account {username} ({analyst_id})",
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="user",
            entity_id=uid,
        )
        db.notify_admins(conn, "ACCOUNT_CREATED", f"New analyst account created: {full_name} ({analyst_id})", "user", uid)
        conn.commit()
        row = db.get_user_by_id(conn, uid)
        return jsonify(db.row_to_user_dict(row)), 201
    finally:
        conn.close()


@admin_bp.get("/analysts")
@auth.require_admin
def list_analysts():
    page = max(1, int(request.args.get("page", 1)))
    page_size = max(1, min(100, int(request.args.get("pageSize", 20))))
    search = (request.args.get("search") or "").strip().lower()
    status_filter = (request.args.get("status") or "").strip().lower()

    where = ["role = 'Analyst'"]
    params: List[Any] = []
    if status_filter and status_filter != "all":
        mapped = "Inactive" if status_filter in ("inactive", "disabled") else "Active"
        where.append("status = ?")
        params.append(mapped)
    if search:
        like = f"%{search}%"
        where.append("(lower(name) LIKE ? OR lower(username) LIKE ? OR lower(email) LIKE ? OR lower(COALESCE(analyst_id, '')) LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = " AND ".join(where)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM users WHERE {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM users WHERE {where_sql} ORDER BY COALESCE(created_at, '') DESC, name ASC LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        now = time.time()
        items = []
        for r in rows:
            d = db.row_to_user_dict(r)
            d["online"] = _is_user_online(conn, r["id"], now)
            d["presence"] = "ONLINE" if d["online"] else "OFFLINE"
            items.append(d)
        return jsonify({"data": items, "meta": {"page": page, "pageSize": page_size, "total": total}}), 200
    finally:
        conn.close()


@admin_bp.get("/analysts/<user_id>")
@auth.require_admin
def get_analyst(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404
        d = db.row_to_user_dict(row)
        d["online"] = _is_user_online(conn, user_id, time.time())
        d["presence"] = "ONLINE" if d["online"] else "OFFLINE"
        mods = conn.execute(
            "SELECT * FROM user_modification_history WHERE user_id = ? ORDER BY changed_at DESC LIMIT 50",
            (user_id,),
        ).fetchall()
        d["modificationHistory"] = [dict(m) for m in mods]
        d["assignedIncidents"] = [
            dict(i)
            for i in conn.execute(
                "SELECT id, incident_code, title, priority, status, due_at, assigned_at FROM incidents WHERE assigned_analyst_id = ? ORDER BY updated_at DESC LIMIT 50",
                (user_id,),
            ).fetchall()
        ]
        d["assignedTasks"] = [
            dict(t)
            for t in conn.execute(
                "SELECT t.id, t.incident_id, i.incident_code, t.title, t.status, t.due_at, t.completed_at FROM incident_tasks t JOIN incidents i ON i.id = t.incident_id WHERE t.assignee_id = ? ORDER BY t.created_at DESC LIMIT 50",
                (user_id,),
            ).fetchall()
        ]
        return jsonify(d), 200
    finally:
        conn.close()


@admin_bp.put("/analysts/<user_id>")
@auth.require_admin
def update_analyst(user_id: str):
    data = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404

        updates: Dict[str, Any] = {}
        conflicts: Dict[str, str] = {}

        if "fullName" in data or "full_name" in data or "name" in data:
            val = str(data.get("fullName") or data.get("full_name") or data.get("name") or "").strip()
            if val and val != row["name"]:
                updates["name"] = val

        if "username" in data:
            val = str(data["username"] or "").strip()
            if val and val.lower() != row["username"].lower():
                if conn.execute("SELECT 1 FROM users WHERE lower(username) = ? AND id != ?", (val.lower(), user_id)).fetchone():
                    conflicts["username"] = "Username already exists."
                else:
                    updates["username"] = val

        if "email" in data:
            val = str(data["email"] or "").strip().lower()
            if val and val != row["email"].lower():
                if conn.execute("SELECT 1 FROM users WHERE lower(email) = ? AND id != ?", (val, user_id)).fetchone():
                    conflicts["email"] = "Email already exists."
                else:
                    updates["email"] = val

        if "analystId" in data or "analyst_id" in data:
            val = str(data.get("analystId") or data.get("analyst_id") or "").strip()
            cur_aid = row["analyst_id"] or ""
            if val and val.lower() != cur_aid.lower():
                if conn.execute("SELECT 1 FROM users WHERE lower(analyst_id) = ? AND id != ?", (val.lower(), user_id)).fetchone():
                    conflicts["analystId"] = "Analyst ID already exists."
                else:
                    updates["analyst_id"] = val

        if "status" in data:
            raw_st = str(data["status"] or "").strip().upper()
            mapped = "Inactive" if raw_st in ("INACTIVE", "DISABLED") else "Active"
            if mapped != row["status"]:
                updates["status"] = mapped

        if conflicts:
            return jsonify({"error": " ".join(conflicts.values()), "fields": conflicts}), 409

        now_iso = db.utc_now_iso()
        if updates:
            set_sql = ", ".join(f"{k} = ?" for k in updates) + ", updated_at = ?"
            conn.execute(f"UPDATE users SET {set_sql} WHERE id = ?", list(updates.values()) + [now_iso, user_id])
            for field_name, new_val in updates.items():
                old_val = row[field_name] if field_name in row.keys() else ""
                conn.execute(
                    """
                    INSERT INTO user_modification_history (id, user_id, field_name, old_value, new_value, changed_by, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (f"UMH-{secrets.token_hex(6).upper()}", user_id, field_name, str(old_val or ""), str(new_val or ""), g.current_user["id"], now_iso),
                )
            if updates.get("status") == "Inactive":
                db.deactivate_user_sessions(
                    conn, user_id, status="REVOKED", ended_reason="ACCOUNT_DEACTIVATED", revoked_by=g.current_user["id"]
                )
                db.publish_sse_event(conn, "account_deactivated", {"user_id": user_id, "username": row["username"]})
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "USER_UPDATED",
                row["email"],
                f"Updated fields: {', '.join(updates.keys())}",
                "Medium" if "status" in updates else "Low",
                _client_ip(),
                user_id=g.current_user["id"],
                entity_type="user",
                entity_id=user_id,
            )
            conn.commit()
        updated = db.get_user_by_id(conn, user_id)
        return jsonify(db.row_to_user_dict(updated)), 200
    finally:
        conn.close()


@admin_bp.patch("/analysts/<user_id>/status")
@auth.require_admin
def set_analyst_status(user_id: str):
    data = request.get_json(silent=True) or {}
    raw_st = str(data.get("status") or "").strip().upper()
    if raw_st not in ("ACTIVE", "INACTIVE", "DISABLED", "ENABLED"):
        return jsonify({"error": "status must be ACTIVE or INACTIVE."}), 400
    new_status = "Inactive" if raw_st in ("INACTIVE", "DISABLED") else "Active"

    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404
        now_iso = db.utc_now_iso()
        conn.execute("UPDATE users SET status = ?, updated_at = ? WHERE id = ?", (new_status, now_iso, user_id))
        conn.execute(
            "INSERT INTO user_modification_history (id, user_id, field_name, old_value, new_value, changed_by, changed_at) VALUES (?, ?, 'status', ?, ?, ?, ?)",
            (f"UMH-{secrets.token_hex(6).upper()}", user_id, row["status"], new_status, g.current_user["id"], now_iso),
        )
        if new_status == "Inactive":
            db.deactivate_user_sessions(
                conn, user_id, status="REVOKED", ended_reason="ACCOUNT_DEACTIVATED", revoked_by=g.current_user["id"]
            )
            db.publish_sse_event(conn, "account_deactivated", {"user_id": user_id, "username": row["username"]})
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "USER_DISABLED" if new_status == "Inactive" else "USER_ACTIVATED",
            row["email"],
            f"Analyst status changed to {new_status}",
            "Medium" if new_status == "Inactive" else "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="user",
            entity_id=user_id,
        )
        conn.commit()
        return jsonify(db.row_to_user_dict(db.get_user_by_id(conn, user_id))), 200
    finally:
        conn.close()


@admin_bp.post("/analysts/<user_id>/reset-password")
@auth.require_admin
def reset_analyst_password(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404

        temp_pwd = f"Tmp!{secrets.token_hex(4)}A9#"
        now_iso = db.utc_now_iso()
        conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 1, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
            (nids_security.hash_password(temp_pwd), now_iso, user_id),
        )
        db.deactivate_user_sessions(
            conn, user_id, status="REVOKED", ended_reason="ADMIN_PASSWORD_RESET", revoked_by=g.current_user["id"]
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "ADMIN_PASSWORD_RESET",
            row["email"],
            "Administrator issued temporary password with forced rotation",
            "Medium",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="user",
            entity_id=user_id,
        )
        conn.commit()
        return jsonify({"temporaryPassword": temp_pwd, "mustChangePassword": True}), 200
    finally:
        conn.close()


@admin_bp.get("/analysts/<user_id>/activity")
@auth.require_admin
def get_analyst_activity(user_id: str):
    page = max(1, int(request.args.get("page", 1)))
    page_size = max(1, min(100, int(request.args.get("pageSize", 20))))
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404
        total = conn.execute("SELECT COUNT(*) FROM analyst_activities WHERE user_id = ?", (user_id,)).fetchone()[0]
        rows = conn.execute(
            "SELECT * FROM analyst_activities WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (user_id, page_size, (page - 1) * page_size),
        ).fetchall()
        return jsonify({"data": [dict(r) for r in rows], "meta": {"page": page, "pageSize": page_size, "total": total}}), 200
    finally:
        conn.close()


@admin_bp.get("/analysts/<user_id>/sessions")
@auth.require_admin
def get_analyst_sessions(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404
        rows = conn.execute(
            "SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", (user_id,)
        ).fetchall()
        now = time.time()
        sessions = []
        for s in rows:
            ua_info = _parse_ua(s["user_agent"] or s["device"])
            start_ts = float(s["created_at"] or now)
            end_ts = now if s["active"] else float(s["last_active_at"] or start_ts)
            sessions.append(
                {
                    "id": s["id"],
                    "loginTime": s["started"],
                    "logoutTime": s["ended_at"],
                    "durationSeconds": max(0, int(end_ts - start_ts)),
                    "status": s["status"] or ("ACTIVE" if s["active"] else "LOGGED_OUT"),
                    "ip": s["ip"],
                    "browser": ua_info["browser"],
                    "device": ua_info["device"],
                    "expiresAt": db.utc_now_iso(float(s["expires_at"])) if s["expires_at"] else None,
                    "active": bool(s["active"]),
                }
            )
        failed_attempts = [
            dict(a)
            for a in conn.execute(
                "SELECT id, ip, reason, created_at FROM login_attempts WHERE user_id = ? AND success = 0 ORDER BY attempted_at DESC LIMIT 20",
                (user_id,),
            ).fetchall()
        ]
        return jsonify({"sessions": sessions, "failedAttempts": failed_attempts}), 200
    finally:
        conn.close()


@admin_bp.get("/analysts/<user_id>/statistics")
@auth.require_admin
def get_analyst_statistics(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row or row["role"] != "Analyst":
            return jsonify({"error": "Analyst not found."}), 404
        return jsonify(_compute_analyst_stats(conn, user_id)), 200
    finally:
        conn.close()


@admin_bp.post("/sessions/<session_id>/revoke")
@auth.require_admin
def revoke_session(session_id: str):
    conn = db.get_connection()
    try:
        sess = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not sess:
            return jsonify({"error": "Session not found."}), 404
        db.deactivate_session(
            conn, session_id, status="REVOKED", ended_reason="ADMIN_REVOKED", revoked_by=g.current_user["id"]
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "SESSION_REVOKED",
            sess["user_id"],
            f"Admin revoked session {session_id}",
            "Medium",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="session",
            entity_id=session_id,
        )
        db.publish_sse_event(conn, "session_revoked", {"session_id": session_id, "user_id": sess["user_id"]})
        conn.commit()
        return jsonify({"ok": True, "sessionId": session_id, "status": "REVOKED"}), 200
    finally:
        conn.close()


@admin_bp.get("/audit-logs")
@auth.require_admin
def list_audit_logs():
    page = max(1, int(request.args.get("page", 1)))
    page_size = max(1, min(100, int(request.args.get("pageSize", 25))))
    action_f = (request.args.get("action") or "").strip()
    user_f = (request.args.get("user") or "").strip().lower()
    date_from = (request.args.get("from") or "").strip()
    date_to = (request.args.get("to") or "").strip()

    where = ["1=1"]
    params: List[Any] = []
    if action_f and action_f.upper() != "ALL":
        where.append("upper(action) = ?")
        params.append(action_f.upper())
    if user_f and user_f != "all":
        where.append("(lower(actor) LIKE ? OR lower(COALESCE(username, '')) LIKE ? OR lower(target) LIKE ?)")
        like = f"%{user_f}%"
        params.extend([like, like, like])
    if date_from:
        where.append("COALESCE(created_at, timestamp) >= ?")
        params.append(date_from)
    if date_to:
        where.append("COALESCE(created_at, timestamp) <= ?")
        params.append(date_to)

    where_sql = " AND ".join(where)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_logs WHERE {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM audit_logs WHERE {where_sql} ORDER BY COALESCE(seq, 0) DESC, timestamp DESC LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        return jsonify({"data": [dict(r) for r in rows], "meta": {"page": page, "pageSize": page_size, "total": total}}), 200
    finally:
        conn.close()


@admin_bp.get("/audit-logs/verify")
@auth.require_admin
def verify_audit_logs():
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM audit_logs WHERE record_hash IS NOT NULL ORDER BY COALESCE(seq, 0) ASC, rowid ASC"
        ).fetchall()
        prev_hash = "GENESIS"
        checked = 0
        for row in rows:
            checked += 1
            rec = {
                "id": row["id"],
                "timestamp": row["timestamp"],
                "user_id": row["user_id"] or "",
                "actor": row["actor"],
                "role": row["role"],
                "action": row["action"],
                "target": row["target"],
                "entity_type": row["entity_type"] or "",
                "entity_id": row["entity_id"] or "",
                "result": row["result"] or "SUCCESS",
                "details": row["details"] or "",
                "severity": row["severity"] or "Low",
                "ip": row["ip"] or "",
            }
            expected = nids_security.compute_audit_hash(rec, prev_hash)
            if row["prev_hash"] != prev_hash or row["record_hash"] != expected:
                return jsonify(
                    {
                        "valid": False,
                        "recordsChecked": checked,
                        "firstBrokenId": row["id"],
                        "firstBrokenSeq": row["seq"],
                        "latestHash": prev_hash,
                    }
                ), 200
            prev_hash = row["record_hash"]
        return jsonify(
            {
                "valid": True,
                "recordsChecked": checked,
                "firstBrokenId": None,
                "firstBrokenSeq": None,
                "latestHash": prev_hash if checked else None,
            }
        ), 200
    finally:
        conn.close()


def _check_overdue_tasks(conn) -> int:
    now_iso = db.utc_now_iso()
    rows = conn.execute(
        """
        SELECT t.*, i.incident_code FROM incident_tasks t
        JOIN incidents i ON i.id = t.incident_id
        WHERE t.status = 'PENDING' AND t.due_at IS NOT NULL AND t.due_at < ? AND t.overdue_notified = 0
        """,
        (now_iso,),
    ).fetchall()
    for t in rows:
        conn.execute("UPDATE incident_tasks SET overdue_notified = 1 WHERE id = ?", (t["id"],))
        db.notify_admins(
            conn,
            "TASK_OVERDUE",
            f"Task '{t['title']}' on {t['incident_code']} is overdue.",
            "task",
            t["id"],
        )
        db.publish_sse_event(
            conn,
            "task_overdue",
            {"task_id": t["id"], "incident_id": t["incident_id"], "incident_code": t["incident_code"]},
        )
    return len(rows)


@admin_bp.get("/dashboard/snapshot")
@auth.require_admin
def dashboard_snapshot():
    conn = db.get_connection()
    try:
        _check_overdue_tasks(conn)
        conn.commit()
        now = time.time()
        analysts = conn.execute("SELECT * FROM users WHERE role = 'Analyst' ORDER BY name ASC").fetchall()
        online_analysts = []
        offline_analysts = []
        for a in analysts:
            d = db.row_to_user_dict(a)
            if _is_user_online(conn, a["id"], now):
                online_analysts.append(d)
            else:
                offline_analysts.append(d)

        active_sessions = [
            dict(s)
            for s in conn.execute(
                """
                SELECT s.id, s.user_id, u.username, u.name, u.role, s.ip, s.device, s.started, s.last_active
                FROM sessions s JOIN users u ON u.id = s.user_id
                WHERE s.active = 1 AND COALESCE(s.status, 'ACTIVE') = 'ACTIVE'
                ORDER BY s.created_at DESC LIMIT 50
                """
            ).fetchall()
        ]
        latest_activity = [
            dict(r)
            for r in conn.execute(
                """
                SELECT a.*, u.username, u.name AS analyst_name
                FROM analyst_activities a JOIN users u ON u.id = a.user_id
                ORDER BY a.created_at DESC LIMIT 20
                """
            ).fetchall()
        ]
        pending_incidents = [
            dict(r)
            for r in conn.execute(
                "SELECT id, incident_code, title, priority, status, due_at, assigned_analyst_id FROM incidents WHERE status IN ('ASSIGNED', 'IN_PROGRESS', 'PENDING', 'REOPENED') ORDER BY updated_at DESC LIMIT 20"
            ).fetchall()
        ]
        completed_incidents = [
            dict(r)
            for r in conn.execute(
                "SELECT id, incident_code, title, priority, completed_at, completed_by FROM incidents WHERE status = 'COMPLETED' ORDER BY completed_at DESC LIMIT 10"
            ).fetchall()
        ]
        pending_requests = [
            dict(r)
            for r in conn.execute(
                """
                SELECT d.*, u.username, u.name AS analyst_name, r.name AS resource_name
                FROM data_access_requests d
                JOIN users u ON u.id = d.analyst_id
                JOIN restricted_resources r ON r.id = d.resource_id
                WHERE d.status = 'PENDING' ORDER BY d.requested_at DESC LIMIT 20
                """
            ).fetchall()
        ]
        last_ev = conn.execute("SELECT COALESCE(MAX(id), 0) FROM sse_events").fetchone()[0]
        return jsonify(
            {
                "lastEventId": last_ev,
                "onlineAnalysts": online_analysts,
                "offlineAnalysts": offline_analysts,
                "activeSessions": active_sessions,
                "latestActivity": latest_activity,
                "pendingIncidents": pending_incidents,
                "recentlyCompletedIncidents": completed_incidents,
                "pendingAccessRequests": pending_requests,
                "monitoring": monitor_service.get_status(),
            }
        ), 200
    finally:
        conn.close()


@admin_bp.get("/events")
@auth.require_admin
def admin_events_stream():
    raw_last = request.headers.get("Last-Event-ID") or request.args.get("lastEventId") or "0"
    try:
        last_id = max(0, int(raw_last))
    except ValueError:
        last_id = 0

    def generate():
        nonlocal last_id
        heartbeat_counter = 0
        while True:
            conn = db.get_connection()
            try:
                _check_overdue_tasks(conn)
                conn.commit()
                rows = conn.execute(
                    "SELECT id, event_type, payload, created_at FROM sse_events WHERE id > ? ORDER BY id ASC LIMIT 50",
                    (last_id,),
                ).fetchall()
            finally:
                conn.close()

            for r in rows:
                last_id = int(r["id"])
                yield f"id: {last_id}\nevent: {r['event_type']}\ndata: {r['payload']}\n\n"

            heartbeat_counter += 1
            if heartbeat_counter >= 5:
                heartbeat_counter = 0
                yield f": heartbeat {db.utc_now_iso()}\n\n"
            time.sleep(2.0)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
