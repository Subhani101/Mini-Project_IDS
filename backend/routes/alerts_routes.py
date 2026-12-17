"""Alerts listing (ranked, paginated), assignment workflow, investigation notes, history, and review routes."""

import json
import re
import secrets
import sqlite3
import uuid

from flask import Blueprint, g, jsonify, request

import auth
import db
import priority
from detector import Detector

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1/alerts")
case_reports_bp = Blueprint("case_reports", __name__, url_prefix="/api/v1/case-reports")
cases_bp = Blueprint("cases", __name__, url_prefix="/api/v1/cases")

_SCRIPT_TAG_RE = re.compile(r"<\s*(script|iframe|object|embed|style)[^>]*>.*?<\s*/\s*\1\s*>", re.IGNORECASE | re.DOTALL)
_EVENT_HANDLER_RE = re.compile(r"\s+on[a-z]+\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
_JS_URI_RE = re.compile(r"javascript\s*:", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _sanitize_report_html(raw_html: str) -> str:
    cleaned = _SCRIPT_TAG_RE.sub("", raw_html or "")
    cleaned = _EVENT_HANDLER_RE.sub("", cleaned)
    cleaned = _JS_URI_RE.sub("", cleaned)
    return cleaned.strip()


def _strip_html_text(html_str: str) -> str:
    text = _HTML_TAG_RE.sub(" ", html_str or "")
    return re.sub(r"\s+", " ", text).strip()


def _row_to_case_report(conn: sqlite3.Connection, row: sqlite3.Row, alert_row=None) -> dict:
    item = {
        "id": row["id"],
        "alertId": row["alert_id"],
        "classification": row["classification"],
        "rationale": row["rationale"],
        "reportHtml": row["report_html"],
        "requiresEscalation": row["requires_escalation"],
        "incidentId": row["incident_id"],
        "incidentCode": row["incident_code"],
        "analystId": row["analyst_id"],
        "analystName": row["analyst_name"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }
    if alert_row is not None:
        item["alert"] = _enrich_alert_row(conn, alert_row)
    return item

CANONICAL_STATUSES = ("New", "Assigned", "Acknowledged", "Investigating", "Resolved")
ASSIGNMENT_PRIORITIES = ("Low", "Medium", "High", "Critical")
ALLOWED_TRANSITIONS = {
    "Assigned": ("Acknowledged", "Investigating"),
    "Acknowledged": ("Investigating", "Resolved"),
    "Investigating": ("Resolved",),
}


def _canonical_status(raw_status: str) -> str:
    val = (raw_status or "").strip()
    if val in CANONICAL_STATUSES:
        return val
    if val == "Unreviewed":
        return "New"
    if val in ("Confirmed", "False Positive"):
        return "Resolved"
    return val or "New"


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _enrich_alert_row(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    item = db.row_to_alert_dict(row)
    item["status"] = _canonical_status(item.get("status", ""))
    item["title"] = f"{item['attack_type']} · {item['protocol']} ({item['source_ip']} -> {item['dest_ip']})"

    asn = conn.execute(
        """
        SELECT aa.*,
               u_an.name AS analyst_name,
               u_an.email AS analyst_email,
               u_ad.name AS assigned_by_name
        FROM alert_assignments aa
        JOIN users u_an ON u_an.id = aa.analyst_id
        JOIN users u_ad ON u_ad.id = aa.assigned_by
        WHERE aa.alert_id = ? AND aa.assignment_status != 'Reassigned'
        ORDER BY CASE WHEN aa.closed_at IS NULL THEN 0 ELSE 1 END, aa.assigned_at DESC
        LIMIT 1
        """,
        (row["id"],),
    ).fetchone()

    if asn:
        item["assignment_id"] = asn["assignment_id"]
        item["analyst_id"] = asn["analyst_id"]
        item["assigned_to_name"] = asn["analyst_name"]
        item["assigned_to_email"] = asn["analyst_email"]
        item["assigned_by"] = asn["assigned_by"]
        item["assigned_by_name"] = asn["assigned_by_name"]
        item["assigned_at"] = asn["assigned_at"]
        item["assignment_status"] = asn["assignment_status"]
        item["assignment_priority"] = asn["priority"]
        item["instructions"] = asn["instructions"]
        item["assignment_closed_at"] = asn["closed_at"]
    else:
        item["assignment_id"] = None
        item["analyst_id"] = None
        item["assigned_to_name"] = None
        item["assigned_to_email"] = None
        item["assigned_by"] = None
        item["assigned_by_name"] = None
        item["assigned_at"] = None
        item["assignment_status"] = None
        item["assignment_priority"] = None
        item["instructions"] = ""
        item["assignment_closed_at"] = None
    cr = conn.execute(
        "SELECT id FROM case_reports WHERE alert_id = ? ORDER BY created_at DESC LIMIT 1",
        (row["id"],),
    ).fetchone()
    item["case_report_id"] = cr["id"] if cr else None
    rep = conn.execute(
        "SELECT id FROM reports WHERE alert_id = ? AND report_kind = 'automatic' ORDER BY created_at DESC LIMIT 1",
        (row["id"],),
    ).fetchone()
    item["report_id"] = rep["id"] if rep else None
    comp = conn.execute(
        "SELECT id, status FROM compliance_records WHERE alert_id = ? ORDER BY created_at DESC LIMIT 1",
        (row["id"],),
    ).fetchone()
    item["compliance_record_id"] = comp["id"] if comp else None
    item["compliance_status"] = comp["status"] if comp else None
    return item


def _user_can_access_alert(conn: sqlite3.Connection, alert_id: int, user: dict) -> bool:
    if user.get("role") == "Admin":
        return True
    row = conn.execute(
        """
        SELECT 1 FROM alert_assignments
        WHERE alert_id = ? AND analyst_id = ? AND assignment_status != 'Reassigned'
        LIMIT 1
        """,
        (alert_id, user["id"]),
    ).fetchone()
    return row is not None


def _compute_monitoring_summary(conn: sqlite3.Connection) -> dict:
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status IN ('New', 'Unreviewed') THEN 1 ELSE 0 END) AS unassigned,
            SUM(CASE WHEN status IN ('Assigned', 'Acknowledged') THEN 1 ELSE 0 END) AS assigned,
            SUM(CASE WHEN status = 'Investigating' THEN 1 ELSE 0 END) AS investigating,
            SUM(CASE WHEN status IN ('Resolved', 'Confirmed', 'False Positive') THEN 1 ELSE 0 END) AS resolved
        FROM alerts
        """
    ).fetchone()

    per_analyst_rows = conn.execute(
        """
        SELECT
            u.id AS analyst_id,
            u.name AS analyst_name,
            u.email AS analyst_email,
            SUM(CASE WHEN aa.closed_at IS NULL AND aa.assignment_status IN ('Assigned', 'Acknowledged', 'Investigating') THEN 1 ELSE 0 END) AS active_count,
            SUM(CASE WHEN aa.assignment_status = 'Resolved' THEN 1 ELSE 0 END) AS resolved_count
        FROM users u
        LEFT JOIN alert_assignments aa ON aa.analyst_id = u.id
        WHERE u.role = 'Analyst' AND u.status = 'Active'
        GROUP BY u.id, u.name, u.email
        ORDER BY u.name ASC
        """
    ).fetchall()

    return {
        "total": int(row["total"] or 0),
        "unassigned": int(row["unassigned"] or 0),
        "assigned": int(row["assigned"] or 0),
        "investigating": int(row["investigating"] or 0),
        "resolved": int(row["resolved"] or 0),
        "perAnalyst": [
            {
                "analystId": r["analyst_id"],
                "name": r["analyst_name"],
                "email": r["analyst_email"],
                "activeCount": int(r["active_count"] or 0),
                "resolvedCount": int(r["resolved_count"] or 0),
            }
            for r in per_analyst_rows
        ],
    }


def _validate_target_analyst(conn: sqlite3.Connection, analyst_id: str):
    if not analyst_id:
        return None, ("analyst_id is required.", 400)
    u = conn.execute("SELECT * FROM users WHERE id = ?", (analyst_id,)).fetchone()
    if not u:
        return None, (f"Analyst '{analyst_id}' not found.", 404)
    if u["role"] != "Analyst":
        return None, ("Only users with the Analyst role can be assigned alerts.", 400)
    if u["status"] != "Active":
        return None, (f"Analyst '{u['name']}' is inactive and cannot be assigned alerts.", 400)
    return u, None


@alerts_bp.get("/analysts")
@auth.require_admin
def list_eligible_analysts():
    """Return active users with the Analyst role and their current active workload."""
    conn = db.get_connection()
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.status, u.job_title, u.shift,
                   COUNT(aa.assignment_id) AS active_assignments
            FROM users u
            LEFT JOIN alert_assignments aa
              ON aa.analyst_id = u.id
             AND aa.closed_at IS NULL
             AND aa.assignment_status IN ('Assigned', 'Acknowledged', 'Investigating')
            WHERE u.role = 'Analyst' AND u.status = 'Active'
            GROUP BY u.id
            ORDER BY active_assignments ASC, u.name ASC
            """
        ).fetchall()
        analysts = [
            {
                "id": r["id"],
                "name": r["name"],
                "email": r["email"],
                "role": r["role"],
                "status": r["status"],
                "jobTitle": r["job_title"] or "SOC Security Analyst",
                "shift": r["shift"] or "",
                "activeAssignments": int(r["active_assignments"] or 0),
            }
            for r in rows
        ]
        return jsonify({"analysts": analysts}), 200
    finally:
        conn.close()


@alerts_bp.get("/my-assignments")
@auth.require_auth
def get_my_assignments():
    """Return alerts assigned specifically to the logged-in user (enforced in SQL)."""
    user = g.current_user
    f_status = (request.args.get("status") or "").strip()
    where_clauses = ["aa.analyst_id = ?", "aa.assignment_status != 'Reassigned'"]
    params = [user["id"]]

    if f_status and f_status.lower() != "all":
        where_clauses.append("lower(a.status) = ?")
        params.append(f_status.lower())

    where_sql = " AND ".join(where_clauses)
    conn = db.get_connection()
    try:
        rows = conn.execute(
            f"""
            SELECT a.*,
                   aa.assignment_id, aa.analyst_id, aa.assigned_by, aa.assigned_at,
                   aa.assignment_status, aa.priority AS assignment_priority,
                   aa.instructions, aa.closed_at AS assignment_closed_at,
                   u_ad.name AS assigned_by_name,
                   (SELECT cr.id FROM case_reports cr WHERE cr.alert_id = a.id ORDER BY cr.created_at DESC LIMIT 1) AS case_report_id
            FROM alert_assignments aa
            JOIN alerts a ON a.id = aa.alert_id
            JOIN users u_ad ON u_ad.id = aa.assigned_by
            WHERE {where_sql}
            ORDER BY CASE WHEN aa.closed_at IS NULL THEN 0 ELSE 1 END,
                     a.priority_score DESC, aa.assigned_at DESC
            """,
            params,
        ).fetchall()

        assignments = []
        for r in rows:
            item = db.row_to_alert_dict(r)
            item["status"] = _canonical_status(item.get("status", ""))
            item["title"] = f"{item['attack_type']} · {item['protocol']} ({item['source_ip']} -> {item['dest_ip']})"
            item["assignment_id"] = r["assignment_id"]
            item["analyst_id"] = r["analyst_id"]
            item["assigned_by"] = r["assigned_by"]
            item["assigned_by_name"] = r["assigned_by_name"]
            item["assigned_at"] = r["assigned_at"]
            item["assignment_status"] = r["assignment_status"]
            item["assignment_priority"] = r["assignment_priority"]
            item["instructions"] = r["instructions"]
            item["assignment_closed_at"] = r["assignment_closed_at"]
            item["case_report_id"] = r["case_report_id"]
            assignments.append(item)

        return jsonify({"assignments": assignments, "total": len(assignments)}), 200
    finally:
        conn.close()


@alerts_bp.get("/assignments")
@auth.require_admin
def list_all_assignments():
    """Admin endpoint: list all alert assignments and summary metrics."""
    conn = db.get_connection()
    try:
        rows = conn.execute(
            """
            SELECT aa.*,
                   a.attack_type, a.priority AS alert_severity, a.status AS alert_status,
                   a.source_ip, a.dest_ip, a.protocol,
                   u_an.name AS analyst_name, u_an.email AS analyst_email,
                   u_ad.name AS assigned_by_name
            FROM alert_assignments aa
            JOIN alerts a ON a.id = aa.alert_id
            JOIN users u_an ON u_an.id = aa.analyst_id
            JOIN users u_ad ON u_ad.id = aa.assigned_by
            ORDER BY aa.assigned_at DESC
            """
        ).fetchall()
        items = [
            {
                "assignment_id": r["assignment_id"],
                "alert_id": r["alert_id"],
                "alert_title": f"{r['attack_type']} · {r['protocol']} ({r['source_ip']} -> {r['dest_ip']})",
                "alert_severity": r["alert_severity"],
                "alert_status": _canonical_status(r["alert_status"]),
                "analyst_id": r["analyst_id"],
                "analyst_name": r["analyst_name"],
                "analyst_email": r["analyst_email"],
                "assigned_by": r["assigned_by"],
                "assigned_by_name": r["assigned_by_name"],
                "assigned_at": r["assigned_at"],
                "assignment_status": r["assignment_status"],
                "priority": r["priority"],
                "instructions": r["instructions"],
                "closed_at": r["closed_at"],
            }
            for r in rows
        ]
        summary = _compute_monitoring_summary(conn)
        return jsonify({"assignments": items, "total": len(items), "summary": summary}), 200
    finally:
        conn.close()


@alerts_bp.get("")
@auth.require_auth
def list_alerts():
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        per_page = max(1, min(200, int(request.args.get("perPage", 20))))
    except ValueError:
        per_page = 20

    f_prio = (request.args.get("priority") or request.args.get("severity") or "").strip()
    f_type = (request.args.get("attack_type") or request.args.get("type") or "").strip()
    f_status = (request.args.get("status") or "").strip()
    f_search = (request.args.get("search") or "").strip().lower()

    where_clauses = ["1=1"]
    params = []

    if g.current_user.get("role") != "Admin":
        where_clauses.append(
            "EXISTS (SELECT 1 FROM alert_assignments aa WHERE aa.alert_id = alerts.id AND aa.analyst_id = ? AND aa.assignment_status != 'Reassigned')"
        )
        params.append(g.current_user["id"])

    if f_prio and f_prio.lower() != "all":
        where_clauses.append("lower(priority) = ?")
        params.append(f_prio.lower())
    if f_type and f_type.lower() != "all":
        where_clauses.append("lower(attack_type) = ?")
        params.append(f_type.lower())
    if f_status and f_status.lower() != "all":
        st_low = f_status.lower()
        if st_low in ("unassigned", "new"):
            where_clauses.append("status IN ('New', 'Unreviewed')")
        elif st_low == "resolved":
            where_clauses.append("status IN ('Resolved', 'Confirmed', 'False Positive')")
        else:
            where_clauses.append("lower(status) = ?")
            params.append(st_low)
    if f_search:
        where_clauses.append(
            "(lower(source_ip) LIKE ? OR lower(dest_ip) LIKE ? OR lower(attack_type) LIKE ? OR CAST(id AS TEXT) LIKE ?)"
        )
        like = f"%{f_search}%"
        params.extend([like, like, like, like])

    where_sql = " AND ".join(where_clauses)
    conn = db.get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"""
            SELECT * FROM alerts
            WHERE {where_sql}
            ORDER BY priority_score DESC, confidence DESC, row_number ASC, id ASC
            LIMIT ? OFFSET ?
            """,
            params + [per_page, offset],
        ).fetchall()
        alerts = [_enrich_alert_row(conn, r) for r in rows]
        summary = _compute_monitoring_summary(conn) if g.current_user.get("role") == "Admin" else None
    finally:
        conn.close()

    detector_status = Detector().status()
    payload = {
        "alerts": alerts,
        "total": total,
        "page": page,
        "perPage": per_page,
        "detector_status": detector_status,
    }
    if summary is not None:
        payload["summary"] = summary
    return jsonify(payload), 200


@alerts_bp.get("/<int:alert_id>")
@auth.require_auth
def get_alert(alert_id: int):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        if not _user_can_access_alert(conn, alert_id, g.current_user):
            return jsonify({"error": "Not authorised to access this alert."}), 403

        item = _enrich_alert_row(conn, row)
        notes_rows = conn.execute(
            "SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY id ASC",
            (alert_id,),
        ).fetchall()
        item["notes"] = [
            {
                "id": n["id"],
                "alert_id": n["alert_id"],
                "assignment_id": n["assignment_id"],
                "author_id": n["author_id"],
                "author_name": n["author_name"],
                "author_role": n["author_role"],
                "note": n["note"],
                "created_at": n["created_at"],
            }
            for n in notes_rows
        ]
        return jsonify(item), 200
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/assign")
@auth.require_admin
def assign_alert(alert_id: int):
    """Assign an unassigned alert to an active Analyst inside a DB transaction."""
    data = request.get_json(silent=True) or {}
    analyst_id = str(data.get("analyst_id") or data.get("analystId") or "").strip()
    prio = str(data.get("priority") or "Medium").strip()
    instructions = str(data.get("instructions") or "").strip()

    if prio not in ASSIGNMENT_PRIORITIES:
        return jsonify({"error": "Priority must be Low, Medium, High, or Critical."}), 400

    conn = db.get_connection()
    try:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404

        cur_status = _canonical_status(alert_row["status"])
        if cur_status == "Resolved":
            return jsonify({"error": "Resolved alerts cannot be assigned."}), 400

        existing = conn.execute(
            "SELECT assignment_id FROM alert_assignments WHERE alert_id = ? AND closed_at IS NULL",
            (alert_id,),
        ).fetchone()
        if existing:
            return jsonify({"error": "Alert already has an active assignment. Use reassign instead."}), 409

        analyst_row, err = _validate_target_analyst(conn, analyst_id)
        if err:
            return jsonify({"error": err[0]}), err[1]

        now_iso = db.utc_now_iso()
        assignment_id = f"ASN-{uuid.uuid4().hex[:10].upper()}"
        admin_user = g.current_user

        conn.execute(
            """
            INSERT INTO alert_assignments (
                assignment_id, alert_id, analyst_id, assigned_by, assigned_at,
                assignment_status, priority, instructions, closed_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'Assigned', ?, ?, NULL, ?)
            """,
            (
                assignment_id,
                alert_id,
                analyst_row["id"],
                admin_user["id"],
                now_iso,
                prio,
                instructions,
                now_iso,
            ),
        )
        conn.execute("UPDATE alerts SET status = 'Assigned' WHERE id = ?", (alert_id,))
        conn.execute(
            """
            INSERT INTO alert_status_history (
                alert_id, assignment_id, from_status, to_status,
                changed_by, changed_by_name, changed_by_role, note, created_at
            ) VALUES (?, ?, ?, 'Assigned', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                assignment_id,
                cur_status,
                admin_user["id"],
                admin_user["name"],
                admin_user["role"],
                f"Assigned to {analyst_row['name']} ({analyst_row['id']})" + (f": {instructions}" if instructions else ""),
                now_iso,
            ),
        )
        db.add_audit_log(
            conn,
            admin_user["name"],
            admin_user["role"],
            "ALERT_ASSIGNED",
            f"Alert #{alert_id}",
            f"Assigned Alert #{alert_id} to {analyst_row['name']} ({analyst_row['id']}) [priority={prio}]",
            alert_row["priority"] or "Medium",
            _client_ip(),
            user_id=admin_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(_enrich_alert_row(conn, updated)), 201
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/reassign")
@auth.require_admin
def reassign_alert(alert_id: int):
    """Close previous active assignment and create a new one without overwriting history."""
    data = request.get_json(silent=True) or {}
    analyst_id = str(data.get("analyst_id") or data.get("analystId") or "").strip()
    prio = str(data.get("priority") or "Medium").strip()
    instructions = str(data.get("instructions") or "").strip()

    if prio not in ASSIGNMENT_PRIORITIES:
        return jsonify({"error": "Priority must be Low, Medium, High, or Critical."}), 400

    conn = db.get_connection()
    try:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404

        cur_status = _canonical_status(alert_row["status"])

        analyst_row, err = _validate_target_analyst(conn, analyst_id)
        if err:
            return jsonify({"error": err[0]}), err[1]

        prev = conn.execute(
            """
            SELECT aa.*, u.name AS prev_analyst_name
            FROM alert_assignments aa
            JOIN users u ON u.id = aa.analyst_id
            WHERE aa.alert_id = ? AND aa.closed_at IS NULL
            """,
            (alert_id,),
        ).fetchone()
        if prev and prev["analyst_id"] == analyst_row["id"]:
            return jsonify({"error": f"Alert #{alert_id} is already assigned to {analyst_row['name']}."}), 400

        now_iso = db.utc_now_iso()
        new_assignment_id = f"ASN-{uuid.uuid4().hex[:10].upper()}"
        admin_user = g.current_user

        if prev:
            conn.execute(
                """
                UPDATE alert_assignments
                SET assignment_status = 'Reassigned', closed_at = ?, updated_at = ?
                WHERE assignment_id = ?
                """,
                (now_iso, now_iso, prev["assignment_id"]),
            )

        conn.execute(
            """
            INSERT INTO alert_assignments (
                assignment_id, alert_id, analyst_id, assigned_by, assigned_at,
                assignment_status, priority, instructions, closed_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'Assigned', ?, ?, NULL, ?)
            """,
            (
                new_assignment_id,
                alert_id,
                analyst_row["id"],
                admin_user["id"],
                now_iso,
                prio,
                instructions,
                now_iso,
            ),
        )
        conn.execute("UPDATE alerts SET status = 'Assigned', needs_review = 1 WHERE id = ?", (alert_id,))

        prev_desc = f"from {prev['prev_analyst_name']} ({prev['analyst_id']}) " if prev else ""
        conn.execute(
            """
            INSERT INTO alert_status_history (
                alert_id, assignment_id, from_status, to_status,
                changed_by, changed_by_name, changed_by_role, note, created_at
            ) VALUES (?, ?, ?, 'Assigned', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                new_assignment_id,
                cur_status,
                admin_user["id"],
                admin_user["name"],
                admin_user["role"],
                f"Reassigned {prev_desc}to {analyst_row['name']} ({analyst_row['id']})" + (f": {instructions}" if instructions else ""),
                now_iso,
            ),
        )
        db.add_audit_log(
            conn,
            admin_user["name"],
            admin_user["role"],
            "ALERT_REASSIGNED",
            f"Alert #{alert_id}",
            f"Reassigned Alert #{alert_id} {prev_desc}to {analyst_row['name']} ({analyst_row['id']})",
            alert_row["priority"] or "Medium",
            _client_ip(),
            user_id=admin_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(_enrich_alert_row(conn, updated)), 200
    finally:
        conn.close()


@alerts_bp.patch("/<int:alert_id>/status")
@auth.require_auth
def update_alert_status(alert_id: int):
    """Transition an assigned alert through Acknowledged -> Investigating -> Resolved."""
    data = request.get_json(silent=True) or {}
    target_status = str(data.get("status") or "").strip()
    note = str(data.get("note") or "").strip()

    if target_status not in ("Acknowledged", "Investigating", "Resolved"):
        return jsonify({"error": "Invalid status. Allowed: Acknowledged, Investigating, Resolved."}), 400

    conn = db.get_connection()
    try:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404

        active_asn = conn.execute(
            "SELECT * FROM alert_assignments WHERE alert_id = ? AND closed_at IS NULL",
            (alert_id,),
        ).fetchone()
        if not active_asn:
            return jsonify({"error": "Alert has no active assignment."}), 400

        user = g.current_user
        if user["role"] != "Admin" and active_asn["analyst_id"] != user["id"]:
            return jsonify({"error": "Not authorised to update another analyst's assignment."}), 403

        cur_status = _canonical_status(alert_row["status"])
        allowed_next = ALLOWED_TRANSITIONS.get(cur_status, ())
        if target_status not in allowed_next:
            return jsonify(
                {"error": f"Cannot transition alert from '{cur_status}' to '{target_status}'."}
            ), 400

        now_iso = db.utc_now_iso()
        closed_at = now_iso if target_status == "Resolved" else None
        needs_review = 0 if target_status == "Resolved" else alert_row["needs_review"]

        conn.execute(
            "UPDATE alerts SET status = ?, needs_review = ? WHERE id = ?",
            (target_status, needs_review, alert_id),
        )
        conn.execute(
            """
            UPDATE alert_assignments
            SET assignment_status = ?, closed_at = COALESCE(?, closed_at), updated_at = ?
            WHERE assignment_id = ?
            """,
            (target_status, closed_at, now_iso, active_asn["assignment_id"]),
        )
        conn.execute(
            """
            INSERT INTO alert_status_history (
                alert_id, assignment_id, from_status, to_status,
                changed_by, changed_by_name, changed_by_role, note, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                active_asn["assignment_id"],
                cur_status,
                target_status,
                user["id"],
                user["name"],
                user["role"],
                note,
                now_iso,
            ),
        )
        if note:
            conn.execute(
                """
                INSERT INTO alert_notes (
                    alert_id, assignment_id, author_id, author_name, author_role, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (alert_id, active_asn["assignment_id"], user["id"], user["name"], user["role"], note, now_iso),
            )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            f"ALERT_{target_status.upper()}",
            f"Alert #{alert_id}",
            f"Status changed from {cur_status} to {target_status}" + (f": {note}" if note else ""),
            alert_row["priority"] or "Medium",
            _client_ip(),
            user_id=user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(_enrich_alert_row(conn, updated)), 200
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/notes")
@auth.require_auth
def add_alert_note(alert_id: int):
    """Append an investigation note (append-only, timestamped, with author)."""
    data = request.get_json(silent=True) or {}
    note = str(data.get("note") or "").strip()
    if not note:
        return jsonify({"error": "Note text is required."}), 400

    conn = db.get_connection()
    try:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404

        user = g.current_user
        if not _user_can_access_alert(conn, alert_id, user):
            return jsonify({"error": "Not authorised to add notes to this alert."}), 403

        active_asn = conn.execute(
            "SELECT assignment_id FROM alert_assignments WHERE alert_id = ? AND assignment_status != 'Reassigned' ORDER BY assigned_at DESC LIMIT 1",
            (alert_id,),
        ).fetchone()
        assignment_id = active_asn["assignment_id"] if active_asn else None
        now_iso = db.utc_now_iso()

        cur = conn.execute(
            """
            INSERT INTO alert_notes (
                alert_id, assignment_id, author_id, author_name, author_role, note, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (alert_id, assignment_id, user["id"], user["name"], user["role"], note, now_iso),
        )
        note_id = cur.lastrowid
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "ALERT_NOTE_ADDED",
            f"Alert #{alert_id}",
            note[:200],
            alert_row["priority"] or "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        created = conn.execute("SELECT * FROM alert_notes WHERE id = ?", (note_id,)).fetchone()
        return jsonify(
            {
                "id": created["id"],
                "alert_id": created["alert_id"],
                "assignment_id": created["assignment_id"],
                "author_id": created["author_id"],
                "author_name": created["author_name"],
                "author_role": created["author_role"],
                "note": created["note"],
                "created_at": created["created_at"],
            }
        ), 201
    finally:
        conn.close()


@alerts_bp.get("/<int:alert_id>/history")
@auth.require_auth
def get_alert_history(alert_id: int):
    """Return full assignment history, status transitions, and investigation notes for an alert."""
    conn = db.get_connection()
    try:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        if not _user_can_access_alert(conn, alert_id, g.current_user):
            return jsonify({"error": "Not authorised to view history for this alert."}), 403

        assignments = conn.execute(
            """
            SELECT aa.*,
                   u_an.name AS analyst_name, u_an.email AS analyst_email,
                   u_ad.name AS assigned_by_name
            FROM alert_assignments aa
            JOIN users u_an ON u_an.id = aa.analyst_id
            JOIN users u_ad ON u_ad.id = aa.assigned_by
            WHERE aa.alert_id = ?
            ORDER BY aa.assigned_at ASC
            """,
            (alert_id,),
        ).fetchall()

        history = conn.execute(
            "SELECT * FROM alert_status_history WHERE alert_id = ? ORDER BY id ASC",
            (alert_id,),
        ).fetchall()

        notes = conn.execute(
            "SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY id ASC",
            (alert_id,),
        ).fetchall()

        return jsonify(
            {
                "alertId": alert_id,
                "assignments": [
                    {
                        "assignment_id": r["assignment_id"],
                        "analyst_id": r["analyst_id"],
                        "analyst_name": r["analyst_name"],
                        "analyst_email": r["analyst_email"],
                        "assigned_by": r["assigned_by"],
                        "assigned_by_name": r["assigned_by_name"],
                        "assigned_at": r["assigned_at"],
                        "assignment_status": r["assignment_status"],
                        "priority": r["priority"],
                        "instructions": r["instructions"],
                        "closed_at": r["closed_at"],
                    }
                    for r in assignments
                ],
                "statusHistory": [
                    {
                        "id": h["id"],
                        "assignment_id": h["assignment_id"],
                        "from_status": h["from_status"],
                        "to_status": h["to_status"],
                        "changed_by": h["changed_by"],
                        "changed_by_name": h["changed_by_name"],
                        "changed_by_role": h["changed_by_role"],
                        "note": h["note"],
                        "created_at": h["created_at"],
                    }
                    for h in history
                ],
                "notes": [
                    {
                        "id": n["id"],
                        "assignment_id": n["assignment_id"],
                        "author_id": n["author_id"],
                        "author_name": n["author_name"],
                        "author_role": n["author_role"],
                        "note": n["note"],
                        "created_at": n["created_at"],
                    }
                    for n in notes
                ],
            }
        ), 200
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/review")
@auth.require_auth
def review_alert(alert_id: int):
    data = request.get_json(silent=True) or {}
    raw_action = str(data.get("action") or data.get("decision") or "").strip()
    note = str(data.get("note") or data.get("reason") or "").strip()

    action_map = {
        "Confirm": "Confirmed",
        "Confirmed": "Confirmed",
        "Confirmed Attack": "Confirmed",
        "FalsePositive": "False Positive",
        "False Positive": "False Positive",
        "False positive": "False Positive",
    }
    if raw_action not in action_map:
        return jsonify({"error": "Invalid review action. Allowed: 'Confirm' or 'FalsePositive'."}), 400

    new_status = action_map[raw_action]
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        if not _user_can_access_alert(conn, alert_id, g.current_user):
            return jsonify({"error": "Not authorised to review this alert."}), 403
        conn.execute(
            "UPDATE alerts SET status = ?, needs_review = 0, analyst_note = ? WHERE id = ?",
            (new_status, note if note else row["analyst_note"], alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(db.row_to_alert_dict(updated))
    finally:
        conn.close()


@alerts_bp.post("")
@auth.require_admin
def create_manual_alert():
    data = request.get_json(silent=True) or {}
    attack_type = str(data.get("attack_type") or data.get("attackType") or "").strip()
    try:
        confidence = float(data.get("confidence", 0.85))
    except (TypeError, ValueError):
        return jsonify({"error": "confidence must be a number between 0 and 1."}), 400
    source_ip = str(data.get("source_ip") or data.get("sourceIp") or "").strip()
    dest_ip = str(data.get("dest_ip") or data.get("destIp") or "").strip()
    protocol = str(data.get("protocol") or "TCP").strip().upper()
    try:
        src_port = int(data.get("src_port") or 0)
        dst_port = int(data.get("dst_port") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": "Ports must be integers."}), 400
    note = str(data.get("analyst_note") or data.get("note") or "").strip()

    if not attack_type or not source_ip or not dest_ip:
        return jsonify({"error": "attack_type, source_ip, and dest_ip are required."}), 400

    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        try:
            ev = priority.evaluate_prediction({"attack_type": attack_type, "confidence": confidence}, med, high)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if ev["decision"] == "ALLOW":
            return jsonify({"error": "Normal traffic cannot be created as an alert."}), 400

        ids = db.insert_alerts(
            conn,
            [
                {
                    "upload_id": "MANUAL",
                    "row_number": 0,
                    "attack_type": ev["attack_type"],
                    "confidence": ev["confidence"],
                    "severity_weight": ev["severity_weight"],
                    "priority_score": ev["priority_score"],
                    "priority": ev["priority"],
                    "status": "New",
                    "needs_review": True,
                    "top_features": [],
                    "source_ip": source_ip,
                    "dest_ip": dest_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol,
                }
            ],
        )
        new_id = ids[0]
        if note:
            conn.execute("UPDATE alerts SET analyst_note = ? WHERE id = ?", (note, new_id))
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "ALERT_CREATED",
            f"Alert #{new_id}",
            f"Manual {ev['attack_type']} alert ({source_ip} -> {dest_ip})",
            ev["priority"],
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(new_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (new_id,)).fetchone()
        return jsonify(_enrich_alert_row(conn, row)), 201
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/quarantine")
@auth.require_admin
def quarantine_alert(alert_id: int):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    if not reason:
        return jsonify({"error": "A reason is required for emergency quarantine."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        conn.execute(
            "UPDATE alerts SET status = 'Resolved', needs_review = 0, analyst_note = ? WHERE id = ?",
            (f"QUARANTINED: {reason}", alert_id),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "EMERGENCY_QUARANTINE",
            f"Alert #{alert_id}",
            reason,
            "High",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        payload = _enrich_alert_row(conn, updated)
        payload["quarantined"] = True
        return jsonify(payload), 200
    finally:
        conn.close()


@alerts_bp.delete("/<int:alert_id>")
@auth.require_admin
def revoke_alert(alert_id: int):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    if not reason:
        return jsonify({"error": "A reason is required to revoke an alert."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "ALERT_REVOKE",
            f"Alert #{alert_id}",
            reason,
            "High",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        return jsonify({"revoked": alert_id}), 200
    finally:
        conn.close()


def _create_compliance_record_tx(conn: sqlite3.Connection, comp_id: str, incident_id, alert_id: int, case_id: str, report_id: str, category: str, severity: str, resolution_details: str, evidence_refs_json: str, now_iso: str) -> None:
    conn.execute(
        """
        INSERT INTO compliance_records (
            id, incident_id, alert_id, case_id, report_id, framework, category,
            severity, resolution_details, evidence_refs, status, review_status,
            last_updated, created_at
        ) VALUES (?, ?, ?, ?, ?, 'ISO-27001', ?, ?, ?, ?, 'pending_review', 'Pending', ?, ?)
        """,
        (
            comp_id,
            incident_id,
            alert_id,
            case_id,
            report_id,
            category,
            severity,
            resolution_details,
            evidence_refs_json,
            now_iso,
            now_iso,
        ),
    )


def _resolve_and_generate_records(
    conn: sqlite3.Connection,
    alert_row: sqlite3.Row,
    user: dict,
    classification: str,
    rationale: str,
    clean_html: str,
    requires_escalation: str,
    actions_taken: str = "",
    resolution_summary: str = "",
):
    """Atomically resolve an alert/case, create automatic report + pending_review compliance record, and audit."""
    alert_id = alert_row["id"]
    cur_status = _canonical_status(alert_row["status"])

    # Idempotency: if already resolved and automatic report + compliance record exist, return them with no duplicates
    if cur_status == "Resolved":
        existing_cr = conn.execute(
            "SELECT * FROM case_reports WHERE alert_id = ? ORDER BY created_at DESC LIMIT 1",
            (alert_id,),
        ).fetchone()
        if existing_cr:
            existing_rep = conn.execute(
                "SELECT * FROM reports WHERE case_id = ? AND report_kind = 'automatic' LIMIT 1",
                (existing_cr["id"],),
            ).fetchone()
            existing_comp = conn.execute(
                "SELECT * FROM compliance_records WHERE report_id = ? LIMIT 1",
                (existing_rep["id"],),
            ).fetchone() if existing_rep else None
            if existing_rep and existing_comp:
                payload = _row_to_case_report(conn, existing_cr, alert_row)
                payload["reportId"] = existing_rep["id"]
                payload["complianceRecordId"] = existing_comp["id"]
                payload["idempotent"] = True
                return payload, 200

    now_iso = db.utc_now_iso()
    case_id = f"CR-{secrets.token_hex(4).upper()}"
    auto_report_id = f"RPT-{secrets.token_hex(4).upper()}"
    comp_id = f"CMP-{secrets.token_hex(4).upper()}"
    incident_id = None
    incident_code = None

    try:
        if requires_escalation == "Yes":
            incident_id = str(uuid.uuid4())
            count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] + 1
            incident_code = f"INC-{count:06d}"
            while conn.execute("SELECT 1 FROM incidents WHERE incident_code = ?", (incident_code,)).fetchone():
                count += 1
                incident_code = f"INC-{count:06d}"

            prio_map = {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW"}
            inc_prio = prio_map.get(alert_row["priority"], "MEDIUM")
            inc_title = f"Escalated Alert #{alert_id}: {alert_row['attack_type']} ({alert_row['source_ip']} -> {alert_row['dest_ip']})"
            inc_desc = rationale or f"Escalated from Alert #{alert_id} ({classification}). Case Report {case_id}."
            assigned_analyst = user["id"] if user["role"] == "Analyst" else None

            conn.execute(
                """
                INSERT INTO incidents (
                    id, incident_code, title, description, priority, status,
                    assigned_analyst_id, assigned_at, created_by, created_at, updated_at, version
                ) VALUES (?, ?, ?, ?, ?, 'ASSIGNED', ?, ?, ?, ?, ?, 1)
                """,
                (
                    incident_id,
                    incident_code,
                    inc_title,
                    inc_desc,
                    inc_prio,
                    assigned_analyst,
                    now_iso if assigned_analyst else None,
                    user["id"],
                    now_iso,
                    now_iso,
                ),
            )
            db.add_audit_log(
                conn,
                user["name"],
                user["role"],
                "INCIDENT_CREATED",
                incident_code,
                f"Escalated from Alert #{alert_id} via Case Report {case_id}",
                alert_row["priority"] or "Medium",
                _client_ip(),
                user_id=user["id"],
                entity_type="incident",
                entity_id=incident_id,
            )

        conn.execute(
            """
            INSERT INTO case_reports (
                id, alert_id, classification, rationale, report_html,
                requires_escalation, incident_id, incident_code,
                analyst_id, analyst_name, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                alert_id,
                classification,
                rationale,
                clean_html,
                requires_escalation,
                incident_id,
                incident_code,
                user["id"],
                user["name"],
                now_iso,
                now_iso,
            ),
        )

        active_asn = conn.execute(
            "SELECT * FROM alert_assignments WHERE alert_id = ? AND closed_at IS NULL",
            (alert_id,),
        ).fetchone()
        if active_asn:
            conn.execute(
                """
                UPDATE alert_assignments
                SET assignment_status = 'Resolved', closed_at = ?, updated_at = ?
                WHERE assignment_id = ?
                """,
                (now_iso, now_iso, active_asn["assignment_id"]),
            )

        conn.execute(
            """
            UPDATE alerts
            SET status = 'Resolved',
                needs_review = 0,
                analyst_note = CASE WHEN ? != '' THEN ? ELSE analyst_note END
            WHERE id = ?
            """,
            (rationale, rationale, alert_id),
        )
        conn.execute(
            """
            INSERT INTO alert_status_history (
                alert_id, assignment_id, from_status, to_status,
                changed_by, changed_by_name, changed_by_role, note, created_at
            ) VALUES (?, ?, ?, 'Resolved', ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                active_asn["assignment_id"] if active_asn else None,
                cur_status,
                user["id"],
                user["name"],
                user["role"],
                f"Submitted Case Report {case_id} ({classification}, escalation={requires_escalation})",
                now_iso,
            ),
        )

        notes_rows = conn.execute(
            "SELECT author_name, note, created_at FROM alert_notes WHERE alert_id = ? ORDER BY id ASC",
            (alert_id,),
        ).fetchall()
        notes_text = "\n".join(f"[{n['created_at']}] {n['author_name']}: {n['note']}" for n in notes_rows)
        plain_report = _strip_html_text(clean_html)
        inv_details = (notes_text + ("\n\n" + plain_report if plain_report else "")).strip()
        res_summary = resolution_summary or rationale or f"Resolved as {classification}."
        act_taken = actions_taken or ("Escalated to Incident " + incident_code if incident_code else f"Classified as {classification} and closed.")
        src_engine = alert_row["upload_id"] or "Rule Engine"
        ev_refs = json.dumps([f"ALERT-{alert_id}", f"CASE-{case_id}"] + ([incident_code] if incident_code else []))
        report_title = f"Case Report: Alert #{alert_id} — {alert_row['attack_type']} ({classification})"
        report_prio = (active_asn["priority"] if active_asn else None) or alert_row["priority"] or "Medium"
        body_payload = json.dumps(
            {
                "classification": classification,
                "rationale": rationale,
                "reportHtml": clean_html,
                "requiresEscalation": requires_escalation,
                "incidentCode": incident_code,
            }
        )

        conn.execute(
            """
            INSERT INTO reports (
                id, title, type, date_range, format, status, size_bytes,
                created_by, created_by_id, created_at,
                case_id, alert_id, report_kind, category, description,
                severity, priority, source, source_ip, dest_ip, detected_at,
                assigned_analyst_id, assigned_analyst_name,
                investigation_details, actions_taken, resolution_summary,
                resolved_at, evidence_refs, attack_category, body_json,
                version, updated_at, published_at
            ) VALUES (?, ?, 'INCIDENT', 'case', 'PDF', 'published', 0, ?, ?, ?, ?, ?, 'automatic', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                auto_report_id,
                report_title,
                user["name"],
                user["id"],
                now_iso,
                case_id,
                alert_id,
                alert_row["attack_type"],
                res_summary,
                alert_row["priority"] or "Medium",
                report_prio,
                src_engine,
                alert_row["source_ip"],
                alert_row["dest_ip"],
                alert_row["flow_start"] or alert_row["created_at"],
                user["id"],
                user["name"],
                inv_details,
                act_taken,
                res_summary,
                now_iso,
                ev_refs,
                alert_row["attack_type"],
                body_payload,
                now_iso,
                now_iso,
            ),
        )

        _create_compliance_record_tx(
            conn,
            comp_id,
            incident_id,
            alert_id,
            case_id,
            auto_report_id,
            alert_row["attack_type"],
            alert_row["priority"] or "Medium",
            res_summary,
            ev_refs,
            now_iso,
        )

        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "CASE_REPORT_SUBMITTED",
            f"Alert #{alert_id}",
            f"Submitted Case Report {case_id} ({classification}, escalation={requires_escalation})",
            alert_row["priority"] or "Low",
            _client_ip(),
            user_id=user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "REPORT_AUTO_GENERATED",
            auto_report_id,
            f"Auto-generated report {auto_report_id} for Alert #{alert_id} / Case {case_id}",
            alert_row["priority"] or "Medium",
            _client_ip(),
            user_id=user["id"],
            entity_type="report",
            entity_id=auto_report_id,
        )
        db.add_audit_log(
            conn,
            user["name"],
            user["role"],
            "COMPLIANCE_RECORD_CREATED",
            comp_id,
            f"Created compliance record {comp_id} (status=pending_review) for Report {auto_report_id}",
            alert_row["priority"] or "Medium",
            _client_ip(),
            user_id=user["id"],
            entity_type="compliance",
            entity_id=comp_id,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise

    report_row = conn.execute("SELECT * FROM case_reports WHERE id = ?", (case_id,)).fetchone()
    updated_alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    payload = _row_to_case_report(conn, report_row, updated_alert)
    payload["reportId"] = auto_report_id
    payload["complianceRecordId"] = comp_id
    payload["idempotent"] = False
    return payload, 201


@alerts_bp.get("/<int:alert_id>/related")
@auth.require_auth
def get_alert_related(alert_id: int):
    """Return linked case, automatic report, compliance record, and incident IDs for an alert."""
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        if not _user_can_access_alert(conn, alert_id, g.current_user):
            return jsonify({"error": "Not authorised to access this alert."}), 403
        cr = conn.execute("SELECT id, incident_id FROM case_reports WHERE alert_id = ? ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        rep = conn.execute("SELECT id FROM reports WHERE alert_id = ? AND report_kind = 'automatic' ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        comp = conn.execute("SELECT id, status FROM compliance_records WHERE alert_id = ? ORDER BY created_at DESC LIMIT 1", (alert_id,)).fetchone()
        return jsonify(
            {
                "alertId": alert_id,
                "caseId": cr["id"] if cr else None,
                "incidentId": cr["incident_id"] if cr else None,
                "reportId": rep["id"] if rep else None,
                "complianceRecordId": comp["id"] if comp else None,
                "complianceStatus": comp["status"] if comp else None,
            }
        ), 200
    finally:
        conn.close()


@cases_bp.post("/<case_id>/resolve")
@auth.require_auth
def resolve_case(case_id: str):
    """Idempotent case resolution endpoint: accepts CR-*, ASN-*, or numeric alert_id."""
    data = request.get_json(silent=True) or {}
    raw_verdict = str(data.get("verdict") or data.get("classification") or "").strip()
    verdict_map = {
        "true_positive": "True Positive",
        "True Positive": "True Positive",
        "false_positive": "False Positive",
        "False Positive": "False Positive",
    }
    classification = verdict_map.get(raw_verdict)
    if not classification:
        return jsonify({"error": "verdict must be 'true_positive' or 'false_positive'."}), 400

    rationale = str(data.get("rationale") or data.get("resolution_summary") or "").strip()
    raw_html = str(data.get("reportHtml") or data.get("investigation_notes") or rationale or f"<p>Resolved as {classification}.</p>")
    clean_html = _sanitize_report_html(raw_html)
    if len(_strip_html_text(clean_html)) < 5:
        return jsonify({"error": "Please provide investigation or resolution details."}), 400

    requires_escalation = str(data.get("requiresEscalation") or "No").strip()
    if requires_escalation not in ("Yes", "No"):
        requires_escalation = "No"
    actions_taken = str(data.get("actions_taken") or data.get("actionsTaken") or "").strip()
    resolution_summary = str(data.get("resolution_summary") or data.get("resolutionSummary") or rationale).strip()

    conn = db.get_connection()
    try:
        alert_id = None
        if case_id.isdigit():
            alert_id = int(case_id)
        else:
            cr = conn.execute("SELECT alert_id FROM case_reports WHERE id = ?", (case_id,)).fetchone()
            if cr:
                alert_id = cr["alert_id"]
            else:
                asn = conn.execute("SELECT alert_id FROM alert_assignments WHERE assignment_id = ?", (case_id,)).fetchone()
                if asn:
                    alert_id = asn["alert_id"]

        if alert_id is None:
            return jsonify({"error": f"Case '{case_id}' not found."}), 404

        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404

        user = g.current_user
        if not _user_can_access_alert(conn, alert_id, user):
            return jsonify({"error": "Not authorised to resolve this case."}), 403

        payload, status_code = _resolve_and_generate_records(
            conn,
            alert_row,
            user,
            classification,
            rationale,
            clean_html,
            requires_escalation,
            actions_taken=actions_taken,
            resolution_summary=resolution_summary,
        )
        return jsonify(payload), status_code
    except Exception:
        return jsonify({"error": "Failed to resolve case cleanly. Transaction rolled back."}), 500
    finally:
        conn.close()


@alerts_bp.post("/<int:alert_id>/case-report")
@auth.require_auth
def submit_case_report(alert_id: int):
    """Validate and save an analyst case report, resolve the alert & assignment, auto-create report + compliance record."""
    data = request.get_json(silent=True) or {}
    classification = str(data.get("classification") or "").strip()
    rationale = str(data.get("rationale") or "").strip()
    raw_html = str(data.get("reportHtml") or data.get("report_html") or "")
    requires_escalation = str(data.get("requiresEscalation") or data.get("requires_escalation") or "").strip()

    if classification not in ("True Positive", "False Positive"):
        return jsonify({"error": "Classification must be 'True Positive' or 'False Positive'."}), 400
    if requires_escalation not in ("Yes", "No"):
        return jsonify({"error": "Escalation selection must be 'Yes' or 'No'."}), 400

    clean_html = _sanitize_report_html(raw_html)
    plain_text = _strip_html_text(clean_html)
    if len(plain_text) < 10:
        return jsonify({"error": "Please provide detailed case report content before submitting."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        user = g.current_user
        if not _user_can_access_alert(conn, alert_id, user):
            return jsonify({"error": "Not authorised to submit a case report for this alert."}), 403

        payload, status_code = _resolve_and_generate_records(
            conn,
            row,
            user,
            classification,
            rationale,
            clean_html,
            requires_escalation,
        )
        return jsonify(payload), status_code
    except Exception:
        return jsonify({"error": "Failed to submit case report. Transaction rolled back."}), 500
    finally:
        conn.close()


@case_reports_bp.get("")
@auth.require_auth
def list_case_reports():
    """List saved case reports (scoped to analyst for Analysts, all for Admins)."""
    user = g.current_user
    conn = db.get_connection()
    try:
        if user.get("role") == "Admin":
            rows = conn.execute(
                """
                SELECT cr.*,
                       a.attack_type AS a_attack_type,
                       a.priority AS a_priority,
                       a.status AS a_status,
                       a.source_ip AS a_source_ip,
                       a.dest_ip AS a_dest_ip,
                       a.protocol AS a_protocol,
                       a.created_at AS a_created_at
                FROM case_reports cr
                JOIN alerts a ON a.id = cr.alert_id
                ORDER BY cr.created_at DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT cr.*,
                       a.attack_type AS a_attack_type,
                       a.priority AS a_priority,
                       a.status AS a_status,
                       a.source_ip AS a_source_ip,
                       a.dest_ip AS a_dest_ip,
                       a.protocol AS a_protocol,
                       a.created_at AS a_created_at
                FROM case_reports cr
                JOIN alerts a ON a.id = cr.alert_id
                WHERE cr.analyst_id = ?
                   OR EXISTS (
                       SELECT 1 FROM alert_assignments aa
                       WHERE aa.alert_id = cr.alert_id AND aa.analyst_id = ? AND aa.assignment_status != 'Reassigned'
                   )
                ORDER BY cr.created_at DESC
                """,
                (user["id"], user["id"]),
            ).fetchall()

        items = []
        for r in rows:
            item = _row_to_case_report(conn, r)
            item["alertSummary"] = {
                "id": r["alert_id"],
                "attack_type": r["a_attack_type"],
                "priority": r["a_priority"],
                "status": _canonical_status(r["a_status"]),
                "source_ip": r["a_source_ip"],
                "dest_ip": r["a_dest_ip"],
                "protocol": r["a_protocol"],
                "created_at": r["a_created_at"],
            }
            items.append(item)
        return jsonify({"reports": items, "total": len(items)}), 200
    finally:
        conn.close()


@case_reports_bp.get("/<report_id>")
@auth.require_auth
def get_case_report(report_id: str):
    """Fetch a single case report (enforcing analyst scoping)."""
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT * FROM case_reports WHERE id = ?", (report_id,)).fetchone()
        if not r:
            return jsonify({"error": "Case report not found."}), 404
        if not _user_can_access_alert(conn, r["alert_id"], g.current_user):
            return jsonify({"error": "Not authorised to view this case report."}), 403
        a = conn.execute("SELECT * FROM alerts WHERE id = ?", (r["alert_id"],)).fetchone()
        return jsonify(_row_to_case_report(conn, r, a)), 200
    finally:
        conn.close()
