"""Incident, Task, Assignment, Response, Status History, and Analyst Activity routes."""

import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from flask import Blueprint, g, jsonify, request

import auth
import db

incidents_bp = Blueprint("incidents", __name__, url_prefix="/api/v1/incidents")

VALID_PRIORITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
VALID_STATUSES = ("ASSIGNED", "IN_PROGRESS", "PENDING", "COMPLETED", "REOPENED")

ALLOWED_TRANSITIONS = {
    "ASSIGNED": {"IN_PROGRESS", "PENDING", "COMPLETED"},
    "IN_PROGRESS": {"PENDING", "COMPLETED"},
    "PENDING": {"IN_PROGRESS", "COMPLETED"},
    "REOPENED": {"IN_PROGRESS", "PENDING", "COMPLETED"},
    "COMPLETED": {"REOPENED"},
}


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _parse_iso_ts(val: Optional[str]) -> Optional[float]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _compute_duration_seconds(conn, incident_id: str, fallback_start_iso: Optional[str], now_iso: str) -> int:
    last_act = conn.execute(
        "SELECT created_at FROM analyst_activities WHERE incident_id = ? ORDER BY created_at DESC LIMIT 1",
        (incident_id,),
    ).fetchone()
    ref_iso = last_act["created_at"] if last_act else fallback_start_iso
    t1 = _parse_iso_ts(ref_iso)
    t2 = _parse_iso_ts(now_iso)
    if t1 is None or t2 is None:
        return 0
    return max(0, int(t2 - t1))


def _row_to_incident(row, now_iso: str) -> Dict[str, Any]:
    due = row["due_at"]
    overdue = bool(due and due < now_iso and row["status"] != "COMPLETED")
    return {
        "id": row["id"],
        "incidentCode": row["incident_code"],
        "title": row["title"],
        "description": row["description"],
        "priority": row["priority"],
        "status": row["status"],
        "assignedAnalystId": row["assigned_analyst_id"],
        "assignedAnalystName": row["analyst_name"] if "analyst_name" in row.keys() else None,
        "assignedAt": row["assigned_at"],
        "dueAt": row["due_at"],
        "completedAt": row["completed_at"],
        "completedBy": row["completed_by"],
        "createdBy": row["created_by"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
        "version": row["version"],
        "overdue": overdue,
    }


def _get_accessible_incident(conn, incident_id: str, user: Dict[str, Any]):
    row = conn.execute(
        """
        SELECT i.*, u.name AS analyst_name
        FROM incidents i
        LEFT JOIN users u ON u.id = i.assigned_analyst_id
        WHERE i.id = ?
        """,
        (incident_id,),
    ).fetchone()
    if not row:
        return None
    if user["role"] != "Admin" and row["assigned_analyst_id"] != user["id"]:
        return None
    return row


def transition_incident_status(
    conn,
    row,
    new_status: str,
    user: Dict[str, Any],
    note: str = "",
    expected_version: Optional[int] = None,
    ip: str = "127.0.0.1",
):
    cur_status = row["status"]
    target = str(new_status or "").strip().upper()
    if target not in VALID_STATUSES:
        return None, ({"error": f"Invalid status '{new_status}'."}, 400)
    if target not in ALLOWED_TRANSITIONS.get(cur_status, set()):
        return None, ({"error": f"Transition from {cur_status} to {target} is not allowed."}, 400)
    if target == "REOPENED" and user["role"] != "Admin":
        return None, ({"error": "Only an Administrator can reopen a completed incident."}, 403)
    if target in ("PENDING", "REOPENED") and not note.strip():
        return None, ({"error": f"A note/reason is required when setting status to {target}."}, 400)

    ver = int(expected_version) if expected_version is not None else int(row["version"])
    now_iso = db.utc_now_iso()
    completed_at = now_iso if target == "COMPLETED" else (None if target == "REOPENED" else row["completed_at"])
    completed_by = user["id"] if target == "COMPLETED" else (None if target == "REOPENED" else row["completed_by"])

    cur = conn.execute(
        """
        UPDATE incidents
        SET status = ?, completed_at = ?, completed_by = ?, updated_at = ?, version = version + 1
        WHERE id = ? AND version = ?
        """,
        (target, completed_at, completed_by, now_iso, row["id"], ver),
    )
    if cur.rowcount == 0:
        latest = conn.execute("SELECT version FROM incidents WHERE id = ?", (row["id"],)).fetchone()
        return None, (
            {
                "error": "Conflict: incident was modified by another request.",
                "currentVersion": latest["version"] if latest else ver,
            },
            409,
        )

    conn.execute(
        """
        INSERT INTO incident_status_history (id, incident_id, changed_by, previous_status, new_status, changed_at, note)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (f"ISH-{secrets.token_hex(6).upper()}", row["id"], user["id"], cur_status, target, now_iso, note.strip()),
    )

    dur = _compute_duration_seconds(conn, row["id"], row["assigned_at"] or row["created_at"], now_iso)
    conn.execute(
        """
        INSERT INTO analyst_activities (
            id, user_id, activity_type, description, incident_id,
            previous_status, new_status, duration_seconds, created_at
        ) VALUES (?, ?, 'STATUS_CHANGE', ?, ?, ?, ?, ?, ?)
        """,
        (
            f"ACT-{secrets.token_hex(6).upper()}",
            user["id"],
            f"Changed {row['incident_code']} status from {cur_status} to {target}" + (f": {note.strip()}" if note.strip() else ""),
            row["id"],
            cur_status,
            target,
            dur,
            now_iso,
        ),
    )

    db.add_audit_log(
        conn,
        user["name"],
        user["role"],
        "INCIDENT_REOPENED" if target == "REOPENED" else "INCIDENT_STATUS_CHANGED",
        row["incident_code"],
        f"{cur_status} -> {target}" + (f" ({note.strip()})" if note.strip() else ""),
        "Medium" if target in ("COMPLETED", "REOPENED") else "Low",
        ip,
        user_id=user["id"],
        entity_type="incident",
        entity_id=row["id"],
    )

    if target == "COMPLETED":
        db.notify_admins(conn, "INCIDENT_COMPLETED", f"Incident {row['incident_code']} marked COMPLETED by {user['name']}.", "incident", row["id"])
    elif user["role"] == "Admin" and row["assigned_analyst_id"]:
        db.create_notification(
            conn,
            row["assigned_analyst_id"],
            "INCIDENT_STATUS_CHANGED",
            f"Administrator updated {row['incident_code']} status to {target}.",
            "incident",
            row["id"],
        )

    db.publish_sse_event(
        conn,
        "incident_status_changed",
        {"incident_id": row["id"], "incident_code": row["incident_code"], "previous": cur_status, "status": target, "by": user["id"]},
    )
    updated = _get_accessible_incident(conn, row["id"], {"role": "Admin", "id": user["id"]})
    return _row_to_incident(updated, now_iso), None


@incidents_bp.post("")
@auth.require_admin
def create_incident():
    data = request.get_json(silent=True) or {}
    title = str(data.get("title") or "").strip()
    description = str(data.get("description") or "").strip()
    prio = str(data.get("priority") or "MEDIUM").strip().upper()
    analyst_id = str(data.get("assignedAnalystId") or data.get("assigned_analyst_id") or "").strip() or None
    due_at = str(data.get("dueAt") or data.get("due_at") or "").strip() or None

    if not title:
        return jsonify({"error": "title is required."}), 400
    if prio not in VALID_PRIORITIES:
        return jsonify({"error": f"priority must be one of {VALID_PRIORITIES}."}), 400

    conn = db.get_connection()
    try:
        if analyst_id:
            a_row = db.get_user_by_id(conn, analyst_id)
            if not a_row or a_row["role"] != "Analyst" or a_row["status"] != "Active":
                return jsonify({"error": "assignedAnalystId must reference an ACTIVE Analyst."}), 400

        inc_id = str(uuid.uuid4())
        count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] + 1
        code = f"INC-{count:06d}"
        while conn.execute("SELECT 1 FROM incidents WHERE incident_code = ?", (code,)).fetchone():
            count += 1
            code = f"INC-{count:06d}"

        now_iso = db.utc_now_iso()
        conn.execute(
            """
            INSERT INTO incidents (
                id, incident_code, title, description, priority, status,
                assigned_analyst_id, assigned_at, due_at, created_by, created_at, updated_at, version
            ) VALUES (?, ?, ?, ?, ?, 'ASSIGNED', ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                inc_id,
                code,
                title,
                description,
                prio,
                analyst_id,
                now_iso if analyst_id else None,
                due_at,
                g.current_user["id"],
                now_iso,
                now_iso,
            ),
        )
        if analyst_id:
            conn.execute(
                """
                INSERT INTO incident_assignments (id, incident_id, from_analyst_id, to_analyst_id, assigned_by, assigned_at, reason)
                VALUES (?, ?, NULL, ?, ?, ?, 'Initial assignment')
                """,
                (f"ASN-{secrets.token_hex(6).upper()}", inc_id, analyst_id, g.current_user["id"], now_iso),
            )
            db.create_notification(
                conn,
                analyst_id,
                "INCIDENT_ASSIGNED",
                f"New {prio} incident {code} assigned: {title}",
                "incident",
                inc_id,
            )

        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "INCIDENT_CREATED",
            code,
            f"Created incident {code} ({prio})",
            "Medium" if prio in ("HIGH", "CRITICAL") else "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="incident",
            entity_id=inc_id,
        )
        db.publish_sse_event(
            conn,
            "incident_created",
            {"incident_id": inc_id, "incident_code": code, "priority": prio, "assigned_analyst_id": analyst_id},
        )
        conn.commit()
        row = _get_accessible_incident(conn, inc_id, g.current_user)
        return jsonify(_row_to_incident(row, now_iso)), 201
    finally:
        conn.close()


@incidents_bp.get("")
@auth.require_auth
def list_incidents():
    page = max(1, int(request.args.get("page", 1)))
    page_size = max(1, min(100, int(request.args.get("pageSize", 20))))
    status_f = (request.args.get("status") or "").strip().upper()
    prio_f = (request.args.get("priority") or "").strip().upper()
    search_f = (request.args.get("search") or "").strip().lower()

    where = ["1=1"]
    params: List[Any] = []
    if g.current_user["role"] != "Admin":
        where.append("i.assigned_analyst_id = ?")
        params.append(g.current_user["id"])
    if status_f and status_f != "ALL":
        where.append("i.status = ?")
        params.append(status_f)
    if prio_f and prio_f != "ALL":
        where.append("i.priority = ?")
        params.append(prio_f)
    if search_f:
        like = f"%{search_f}%"
        where.append("(lower(i.incident_code) LIKE ? OR lower(i.title) LIKE ?)")
        params.extend([like, like])

    where_sql = " AND ".join(where)
    now_iso = db.utc_now_iso()
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM incidents i WHERE {where_sql}", params).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT i.*, u.name AS analyst_name
            FROM incidents i
            LEFT JOIN users u ON u.id = i.assigned_analyst_id
            WHERE {where_sql}
            ORDER BY i.updated_at DESC
            LIMIT ? OFFSET ?
            """,
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        return jsonify(
            {
                "data": [_row_to_incident(r, now_iso) for r in rows],
                "meta": {"page": page, "pageSize": page_size, "total": total},
            }
        ), 200
    finally:
        conn.close()


@incidents_bp.get("/<incident_id>")
@auth.require_auth
def get_incident(incident_id: str):
    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        data = _row_to_incident(row, db.utc_now_iso())
        tasks = conn.execute(
            "SELECT * FROM incident_tasks WHERE incident_id = ? ORDER BY created_at ASC", (incident_id,)
        ).fetchall()
        data["tasks"] = [dict(t) for t in tasks]
        return jsonify(data), 200
    finally:
        conn.close()


@incidents_bp.post("/<incident_id>/assign")
@auth.require_admin
def assign_incident(incident_id: str):
    data = request.get_json(silent=True) or {}
    analyst_id = str(data.get("analystId") or data.get("assignedAnalystId") or "").strip()
    reason = str(data.get("reason") or "").strip()
    due_at = data.get("dueAt")
    expected_version = data.get("version")

    if not analyst_id:
        return jsonify({"error": "analystId is required."}), 400

    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404

        a_row = db.get_user_by_id(conn, analyst_id)
        if not a_row or a_row["role"] != "Analyst" or a_row["status"] != "Active":
            return jsonify({"error": "Target user must be an ACTIVE Analyst."}), 400

        ver = int(expected_version) if expected_version is not None else int(row["version"])
        now_iso = db.utc_now_iso()
        new_due = str(due_at).strip() if due_at else row["due_at"]
        cur = conn.execute(
            """
            UPDATE incidents
            SET assigned_analyst_id = ?, assigned_at = ?, due_at = ?, updated_at = ?, version = version + 1
            WHERE id = ? AND version = ?
            """,
            (analyst_id, now_iso, new_due, now_iso, incident_id, ver),
        )
        if cur.rowcount == 0:
            latest = conn.execute("SELECT version FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            return jsonify({"error": "Conflict: incident version mismatch.", "currentVersion": latest["version"] if latest else ver}), 409

        old_analyst = row["assigned_analyst_id"]
        conn.execute(
            """
            INSERT INTO incident_assignments (id, incident_id, from_analyst_id, to_analyst_id, assigned_by, assigned_at, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (f"ASN-{secrets.token_hex(6).upper()}", incident_id, old_analyst, analyst_id, g.current_user["id"], now_iso, reason),
        )
        if old_analyst and old_analyst != analyst_id:
            db.create_notification(
                conn, old_analyst, "INCIDENT_REASSIGNED", f"Incident {row['incident_code']} was reassigned.", "incident", incident_id
            )
        db.create_notification(
            conn, analyst_id, "INCIDENT_ASSIGNED", f"Incident {row['incident_code']} assigned to you.", "incident", incident_id
        )
        if due_at and due_at != row["due_at"]:
            db.create_notification(
                conn, analyst_id, "DEADLINE_CHANGED", f"Deadline updated for {row['incident_code']} to {new_due}.", "incident", incident_id
            )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "INCIDENT_ASSIGNED",
            row["incident_code"],
            f"Assigned to {a_row['username']}" + (f" ({reason})" if reason else ""),
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="incident",
            entity_id=incident_id,
        )
        db.publish_sse_event(
            conn, "incident_assigned", {"incident_id": incident_id, "incident_code": row["incident_code"], "analyst_id": analyst_id}
        )
        conn.commit()
        return jsonify(_row_to_incident(_get_accessible_incident(conn, incident_id, g.current_user), now_iso)), 200
    finally:
        conn.close()


@incidents_bp.patch("/<incident_id>/status")
@auth.require_auth
def update_incident_status(incident_id: str):
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status") or "").strip().upper()
    note = str(data.get("note") or "").strip()
    version = data.get("version")

    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        res, err = transition_incident_status(conn, row, new_status, g.current_user, note=note, expected_version=version, ip=_client_ip())
        if err:
            conn.rollback()
            return jsonify(err[0]), err[1]
        conn.commit()
        return jsonify(res), 200
    finally:
        conn.close()


@incidents_bp.post("/<incident_id>/reopen")
@auth.require_admin
def reopen_incident(incident_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or data.get("note") or "").strip()
    version = data.get("version")
    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        res, err = transition_incident_status(conn, row, "REOPENED", g.current_user, note=reason, expected_version=version, ip=_client_ip())
        if err:
            conn.rollback()
            return jsonify(err[0]), err[1]
        conn.commit()
        return jsonify(res), 200
    finally:
        conn.close()


@incidents_bp.post("/<incident_id>/tasks")
@auth.require_admin
def create_task(incident_id: str):
    data = request.get_json(silent=True) or {}
    title = str(data.get("title") or "").strip()
    due_at = str(data.get("dueAt") or data.get("due_at") or "").strip() or None
    if not title:
        return jsonify({"error": "title is required."}), 400

    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        assignee_id = str(data.get("assigneeId") or row["assigned_analyst_id"] or "").strip() or None
        tid = f"TSK-{secrets.token_hex(6).upper()}"
        now_iso = db.utc_now_iso()
        conn.execute(
            """
            INSERT INTO incident_tasks (id, incident_id, title, assignee_id, status, due_at, created_at)
            VALUES (?, ?, ?, ?, 'PENDING', ?, ?)
            """,
            (tid, incident_id, title, assignee_id, due_at, now_iso),
        )
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "TASK_CREATED", row["incident_code"], f"Task '{title}' added", "Low", _client_ip(),
            user_id=g.current_user["id"], entity_type="task", entity_id=tid,
        )
        conn.commit()
        task = conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (tid,)).fetchone()
        return jsonify(dict(task)), 201
    finally:
        conn.close()


@incidents_bp.patch("/<incident_id>/tasks/<task_id>")
@auth.require_auth
def update_task(incident_id: str, task_id: str):
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("status") or "COMPLETED").strip().upper()
    if new_status not in ("PENDING", "COMPLETED"):
        return jsonify({"error": "status must be PENDING or COMPLETED."}), 400

    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        task = conn.execute(
            "SELECT * FROM incident_tasks WHERE id = ? AND incident_id = ?", (task_id, incident_id)
        ).fetchone()
        if not task:
            return jsonify({"error": "Task not found."}), 404

        now_iso = db.utc_now_iso()
        prev_st = task["status"]
        comp_at = now_iso if new_status == "COMPLETED" else None
        conn.execute(
            "UPDATE incident_tasks SET status = ?, completed_at = ? WHERE id = ?",
            (new_status, comp_at, task_id),
        )
        dur = _compute_duration_seconds(conn, incident_id, task["created_at"], now_iso)
        conn.execute(
            """
            INSERT INTO analyst_activities (
                id, user_id, activity_type, description, incident_id, task_id,
                previous_status, new_status, duration_seconds, created_at
            ) VALUES (?, ?, 'TASK_UPDATE', ?, ?, ?, ?, ?, ?, ?)
            """,
            (f"ACT-{secrets.token_hex(6).upper()}", g.current_user["id"], f"Task '{task['title']}' marked {new_status}", incident_id, task_id, prev_st, new_status, dur, now_iso),
        )
        if new_status == "COMPLETED":
            db.publish_sse_event(conn, "task_completed", {"incident_id": incident_id, "task_id": task_id, "user_id": g.current_user["id"]})
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (task_id,)).fetchone())), 200
    finally:
        conn.close()


@incidents_bp.post("/<incident_id>/responses")
@auth.require_auth
def submit_response(incident_id: str):
    data = request.get_json(silent=True) or {}
    body = str(data.get("body") or "").strip()
    notes = str(data.get("notes") or "").strip()
    if not body:
        return jsonify({"error": "Response body is required."}), 400

    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        if g.current_user["role"] != "Analyst" or row["assigned_analyst_id"] != g.current_user["id"]:
            return jsonify({"error": "Only the assigned analyst may submit a response."}), 403

        rid = f"RSP-{secrets.token_hex(6).upper()}"
        now_iso = db.utc_now_iso()
        conn.execute(
            "INSERT INTO incident_responses (id, incident_id, analyst_id, body, notes, submitted_at) VALUES (?, ?, ?, ?, ?, ?)",
            (rid, incident_id, g.current_user["id"], body, notes, now_iso),
        )
        dur = _compute_duration_seconds(conn, incident_id, row["assigned_at"] or row["created_at"], now_iso)
        conn.execute(
            """
            INSERT INTO analyst_activities (
                id, user_id, activity_type, description, incident_id,
                previous_status, new_status, duration_seconds, created_at
            ) VALUES (?, ?, 'RESPONSE_SUBMITTED', ?, ?, ?, ?, ?, ?)
            """,
            (f"ACT-{secrets.token_hex(6).upper()}", g.current_user["id"], f"Submitted response for {row['incident_code']}", incident_id, row["status"], row["status"], dur, now_iso),
        )
        db.notify_admins(conn, "RESPONSE_SUBMITTED", f"{g.current_user['name']} submitted a response for {row['incident_code']}.", "incident", incident_id)
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "INCIDENT_RESPONSE_SUBMITTED", row["incident_code"], "Submitted append-only incident response", "Low", _client_ip(),
            user_id=g.current_user["id"], entity_type="incident_response", entity_id=rid,
        )
        db.publish_sse_event(conn, "response_submitted", {"incident_id": incident_id, "incident_code": row["incident_code"], "response_id": rid, "analyst_id": g.current_user["id"]})
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM incident_responses WHERE id = ?", (rid,)).fetchone())), 201
    finally:
        conn.close()


@incidents_bp.get("/<incident_id>/responses")
@auth.require_auth
def list_responses(incident_id: str):
    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        rows = conn.execute(
            """
            SELECT r.*, u.name AS analyst_name, u.username AS analyst_username
            FROM incident_responses r
            JOIN users u ON u.id = r.analyst_id
            WHERE r.incident_id = ?
            ORDER BY r.submitted_at DESC
            """,
            (incident_id,),
        ).fetchall()
        return jsonify([dict(r) for r in rows]), 200
    finally:
        conn.close()


@incidents_bp.get("/<incident_id>/history")
@auth.require_auth
def get_incident_history(incident_id: str):
    conn = db.get_connection()
    try:
        row = _get_accessible_incident(conn, incident_id, g.current_user)
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        status_hist = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM incident_status_history WHERE incident_id = ? ORDER BY changed_at DESC", (incident_id,)
            ).fetchall()
        ]
        assign_hist = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM incident_assignments WHERE incident_id = ? ORDER BY assigned_at DESC", (incident_id,)
            ).fetchall()
        ]
        return jsonify({"statusHistory": status_hist, "assignments": assign_hist}), 200
    finally:
        conn.close()
