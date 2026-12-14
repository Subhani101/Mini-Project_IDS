"""Streaming CSV Export routes (Admin-only, formula-injection safe, audit-logged)."""

import csv
import io
from typing import Any, Callable, Iterable, List, Optional, Tuple

from flask import Blueprint, Response, g, request, stream_with_context

import auth
import db
import nids_security

exports_bp = Blueprint("exports", __name__, url_prefix="/api/v1/admin/exports")

MAX_EXPORT_ROWS = 100_000


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _csv_row(values: Iterable[Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([nids_security.escape_csv_cell(v) for v in values])
    return buf.getvalue()


def _stream_csv(
    filename: str,
    audit_target: str,
    headers: List[str],
    query: str,
    params: List[Any],
    row_mapper: Optional[Callable[[Any], List[Any]]] = None,
) -> Response:
    conn = db.get_connection()
    db.add_audit_log(
        conn,
        g.current_user["name"],
        g.current_user["role"],
        "CSV_EXPORTED",
        audit_target,
        f"Exported {filename}",
        "Low",
        _client_ip(),
        user_id=g.current_user["id"],
        entity_type="export",
        entity_id=filename,
    )
    conn.commit()

    def generate():
        try:
            yield _csv_row(headers)
            cur = conn.execute(query + f" LIMIT {MAX_EXPORT_ROWS + 1}", params)
            count = 0
            truncated = False
            for r in cur:
                count += 1
                if count > MAX_EXPORT_ROWS:
                    truncated = True
                    break
                yield _csv_row(row_mapper(r) if row_mapper else list(r))
            if truncated:
                yield _csv_row(["TRUNCATED", f"Row cap ({MAX_EXPORT_ROWS}) reached; apply narrower filters."])
        finally:
            conn.close()

    return Response(
        stream_with_context(generate()),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _date_filters(col: str) -> Tuple[List[str], List[Any]]:
    where: List[str] = []
    params: List[Any] = []
    date_from = (request.args.get("from") or "").strip()
    date_to = (request.args.get("to") or "").strip()
    if date_from:
        where.append(f"{col} >= ?")
        params.append(date_from)
    if date_to:
        where.append(f"{col} <= ?")
        params.append(date_to)
    return where, params


@exports_bp.get("/analyst-activity")
@auth.require_admin
def export_analyst_activity():
    where, params = _date_filters("a.created_at")
    analyst_id = (request.args.get("analystId") or "").strip()
    act_type = (request.args.get("activityType") or "").strip()
    if analyst_id:
        where.append("a.user_id = ?")
        params.append(analyst_id)
    if act_type and act_type.upper() != "ALL":
        where.append("a.activity_type = ?")
        params.append(act_type)
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "analyst-activity.csv",
        "analyst-activity",
        ["Activity ID", "User ID", "Username", "Type", "Description", "Incident ID", "Task ID", "Previous Status", "New Status", "Duration (s)", "Created At (UTC)"],
        f"""
        SELECT a.id, a.user_id, u.username, a.activity_type, a.description, a.incident_id, a.task_id,
               a.previous_status, a.new_status, a.duration_seconds, a.created_at
        FROM analyst_activities a
        JOIN users u ON u.id = a.user_id
        {wsql}
        ORDER BY a.created_at DESC
        """,
        params,
    )


@exports_bp.get("/analyst-login-history")
@auth.require_admin
def export_login_history():
    return export_sessions()


@exports_bp.get("/sessions")
@auth.require_admin
def export_sessions():
    where, params = _date_filters("s.started")
    analyst_id = (request.args.get("analystId") or "").strip()
    if analyst_id:
        where.append("s.user_id = ?")
        params.append(analyst_id)
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "sessions.csv",
        "sessions",
        ["Session ID", "User ID", "Username", "Role", "Status", "IP Address", "Device", "Login Time (UTC)", "Logout Time (UTC)", "Ended Reason"],
        f"""
        SELECT s.id, s.user_id, u.username, u.role, COALESCE(s.status, CASE WHEN s.active=1 THEN 'ACTIVE' ELSE 'LOGGED_OUT' END),
               s.ip, s.device, s.started, s.ended_at, s.ended_reason
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        {wsql}
        ORDER BY s.created_at DESC
        """,
        params,
    )


@exports_bp.get("/incident-responses")
@auth.require_admin
def export_incident_responses():
    where, params = _date_filters("r.submitted_at")
    analyst_id = (request.args.get("analystId") or "").strip()
    if analyst_id:
        where.append("r.analyst_id = ?")
        params.append(analyst_id)
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "incident-responses.csv",
        "incident-responses",
        ["Response ID", "Incident Code", "Analyst Username", "Body", "Notes", "Submitted At (UTC)"],
        f"""
        SELECT r.id, i.incident_code, u.username, r.body, r.notes, r.submitted_at
        FROM incident_responses r
        JOIN incidents i ON i.id = r.incident_id
        JOIN users u ON u.id = r.analyst_id
        {wsql}
        ORDER BY r.submitted_at DESC
        """,
        params,
    )


def _export_incidents_filtered(filename: str, forced_status: Optional[str] = None) -> Response:
    where, params = _date_filters("i.created_at")
    status_f = forced_status or (request.args.get("status") or "").strip().upper()
    prio_f = (request.args.get("priority") or "").strip().upper()
    analyst_id = (request.args.get("analystId") or "").strip()
    if status_f and status_f != "ALL":
        where.append("i.status = ?")
        params.append(status_f)
    if prio_f and prio_f != "ALL":
        where.append("i.priority = ?")
        params.append(prio_f)
    if analyst_id:
        where.append("i.assigned_analyst_id = ?")
        params.append(analyst_id)
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        filename,
        filename.replace(".csv", ""),
        ["Incident ID", "Code", "Title", "Priority", "Status", "Assigned Analyst", "Assigned At (UTC)", "Due At (UTC)", "Completed At (UTC)", "Created At (UTC)"],
        f"""
        SELECT i.id, i.incident_code, i.title, i.priority, i.status, COALESCE(u.username, ''),
               i.assigned_at, i.due_at, i.completed_at, i.created_at
        FROM incidents i
        LEFT JOIN users u ON u.id = i.assigned_analyst_id
        {wsql}
        ORDER BY i.created_at DESC
        """,
        params,
    )


@exports_bp.get("/assigned-incidents")
@auth.require_admin
def export_assigned_incidents():
    return _export_incidents_filtered("assigned-incidents.csv", "ASSIGNED")


@exports_bp.get("/pending-incidents")
@auth.require_admin
def export_pending_incidents():
    return _export_incidents_filtered("pending-incidents.csv", "PENDING")


@exports_bp.get("/completed-incidents")
@auth.require_admin
def export_completed_incidents():
    return _export_incidents_filtered("completed-incidents.csv", "COMPLETED")


@exports_bp.get("/data-access-requests")
@auth.require_admin
def export_data_access_requests():
    where, params = _date_filters("d.requested_at")
    status_f = (request.args.get("requestStatus") or request.args.get("status") or "").strip().upper()
    if status_f and status_f != "ALL":
        where.append("d.status = ?")
        params.append(status_f)
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "data-access-requests.csv",
        "data-access-requests",
        ["Request ID", "Analyst", "Resource Code", "Resource Name", "Status", "Requested Hours", "Reason", "Requested At (UTC)", "Expires At (UTC)"],
        f"""
        SELECT d.id, u.username, r.resource_code, r.name, d.status, d.requested_duration_hours,
               d.reason, d.requested_at, d.expires_at
        FROM data_access_requests d
        JOIN users u ON u.id = d.analyst_id
        JOIN restricted_resources r ON r.id = d.resource_id
        {wsql}
        ORDER BY d.requested_at DESC
        """,
        params,
    )


@exports_bp.get("/audit-logs")
@auth.require_admin
def export_audit_logs():
    where, params = _date_filters("COALESCE(created_at, timestamp)")
    action_f = (request.args.get("action") or "").strip()
    if action_f and action_f.upper() != "ALL":
        where.append("upper(action) = ?")
        params.append(action_f.upper())
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "audit-logs.csv",
        "audit-logs",
        ["Audit ID", "Seq", "Timestamp (UTC)", "Actor", "Role", "Action", "Target", "Details", "Result", "IP", "Integrity Hash"],
        f"""
        SELECT id, seq, COALESCE(created_at, timestamp), actor, role, action, target, details, COALESCE(result, 'SUCCESS'), ip, COALESCE(record_hash, 'LEGACY')
        FROM audit_logs
        {wsql}
        ORDER BY COALESCE(seq, 0) DESC, timestamp DESC
        """,
        params,
    )


@exports_bp.get("/analyst-performance")
@auth.require_admin
def export_analyst_performance():
    now_iso = db.utc_now_iso()
    return _stream_csv(
        "analyst-performance.csv",
        "analyst-performance",
        ["User ID", "Analyst ID", "Username", "Full Name", "Status", "Assigned", "Completed", "Pending", "In Progress", "Overdue", "Responses"],
        """
        SELECT u.id, COALESCE(u.analyst_id, ''), u.username, u.name, u.status,
               (SELECT COUNT(*) FROM incidents i WHERE i.assigned_analyst_id = u.id),
               (SELECT COUNT(*) FROM incidents i WHERE i.status = 'COMPLETED' AND (i.completed_by = u.id OR (i.completed_by IS NULL AND i.assigned_analyst_id = u.id))),
               (SELECT COUNT(*) FROM incidents i WHERE i.assigned_analyst_id = u.id AND i.status = 'PENDING'),
               (SELECT COUNT(*) FROM incidents i WHERE i.assigned_analyst_id = u.id AND i.status = 'IN_PROGRESS'),
               (SELECT COUNT(*) FROM incidents i WHERE i.assigned_analyst_id = u.id AND i.due_at IS NOT NULL AND i.due_at < ? AND i.status != 'COMPLETED'),
               (SELECT COUNT(*) FROM incident_responses r WHERE r.analyst_id = u.id)
        FROM users u
        WHERE u.role = 'Analyst'
        ORDER BY u.name ASC
        """,
        [now_iso],
    )


@exports_bp.get("/users")
@auth.require_admin
def export_users():
    return _stream_csv(
        "users.csv",
        "users",
        ["User ID", "Analyst ID", "Username", "Full Name", "Email", "Role", "Status", "Last Login (UTC)"],
        "SELECT id, COALESCE(analyst_id, ''), username, name, email, role, status, COALESCE(last_login, '') FROM users ORDER BY role DESC, name ASC",
        [],
    )


@exports_bp.get("/detections")
@exports_bp.get("/alerts")
@auth.require_admin
def export_detections():
    where, params = _date_filters("created_at")
    prio_f = (request.args.get("priority") or "").strip()
    if prio_f and prio_f.lower() != "all":
        where.append("lower(priority) = ?")
        params.append(prio_f.lower())
    wsql = ("WHERE " + " AND ".join(where)) if where else ""
    return _stream_csv(
        "detections.csv",
        "detections",
        ["Alert ID", "Attack Type", "Priority", "Score", "Confidence", "Status", "Source IP", "Dest IP", "Src Port", "Dst Port", "Protocol", "Created At (UTC)"],
        f"""
        SELECT id, attack_type, priority, priority_score, confidence, status,
               source_ip, dest_ip, src_port, dst_port, protocol, created_at
        FROM alerts
        {wsql}
        ORDER BY priority_score DESC, confidence DESC, created_at DESC
        """,
        params,
    )
