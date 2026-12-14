"""Restricted Data Access Request, Approval, Revocation, and Secure File Streaming."""

import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from flask import Blueprint, g, jsonify, request, send_file

import auth
import config
import db

data_access_bp = Blueprint("data_access", __name__, url_prefix="/api/v1")

RESTRICTED_DIR = Path(
    os.environ.get("NIDS_RESTRICTED_DIR", str(config.DATA_DIR / "restricted_files"))
).resolve()
RESTRICTED_DIR.mkdir(parents=True, exist_ok=True)


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def expire_and_notify_requests(conn) -> None:
    """Mark expired APPROVED requests as EXPIRED and send expiring/expired notifications."""
    now = datetime.now(timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    soon_iso = (now + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")

    expiring = conn.execute(
        """
        SELECT d.*, r.name AS resource_name FROM data_access_requests d
        JOIN restricted_resources r ON r.id = d.resource_id
        WHERE d.status = 'APPROVED' AND d.expires_at > ? AND d.expires_at <= ? AND d.expiring_notified = 0
        """,
        (now_iso, soon_iso),
    ).fetchall()
    for row in expiring:
        conn.execute("UPDATE data_access_requests SET expiring_notified = 1 WHERE id = ?", (row["id"],))
        db.create_notification(
            conn,
            row["analyst_id"],
            "ACCESS_EXPIRING_SOON",
            f"Approved access to '{row['resource_name']}' expires within 24 hours ({row['expires_at']}).",
            "data_access_request",
            row["id"],
        )

    expired = conn.execute(
        """
        SELECT d.*, r.name AS resource_name FROM data_access_requests d
        JOIN restricted_resources r ON r.id = d.resource_id
        WHERE d.status = 'APPROVED' AND d.expires_at <= ?
        """,
        (now_iso,),
    ).fetchall()
    for row in expired:
        conn.execute(
            "UPDATE data_access_requests SET status = 'EXPIRED', expired_notified = 1 WHERE id = ?",
            (row["id"],),
        )
        if not row["expired_notified"]:
            db.create_notification(
                conn,
                row["analyst_id"],
                "ACCESS_EXPIRED",
                f"Access to '{row['resource_name']}' has expired.",
                "data_access_request",
                row["id"],
            )
            db.publish_sse_event(
                conn,
                "access_expired",
                {"request_id": row["id"], "analyst_id": row["analyst_id"], "resource_id": row["resource_id"]},
            )


def _check_user_resource_access(conn, user_id: str, resource_id: str) -> Dict[str, Any]:
    """Pure DB check: must belong to user, APPROVED, and approved_from <= now <= expires_at."""
    now_iso = db.utc_now_iso()
    req = conn.execute(
        """
        SELECT * FROM data_access_requests
        WHERE analyst_id = ? AND resource_id = ? AND status = 'APPROVED'
        ORDER BY decided_at DESC
        LIMIT 1
        """,
        (user_id, resource_id),
    ).fetchone()
    if not req:
        return {"allowed": False, "request_id": None, "reason": "No approved access request for this resource."}
    if req["approved_from"] and now_iso < req["approved_from"]:
        return {"allowed": False, "request_id": req["id"], "reason": "Approval window has not started yet."}
    if req["expires_at"] and now_iso > req["expires_at"]:
        conn.execute("UPDATE data_access_requests SET status = 'EXPIRED' WHERE id = ?", (req["id"],))
        return {"allowed": False, "request_id": req["id"], "reason": "Approved access has expired."}
    return {"allowed": True, "request_id": req["id"], "reason": ""}


@data_access_bp.get("/data-access/resources")
@auth.require_auth
def list_resources():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT id, resource_code, name, classification, created_at FROM restricted_resources ORDER BY created_at DESC").fetchall()
        return jsonify([dict(r) for r in rows]), 200
    finally:
        conn.close()


@data_access_bp.post("/data-access/resources")
@auth.require_admin
def register_resource():
    data = request.get_json(silent=True) or {}
    code = str(data.get("resourceCode") or data.get("resource_code") or "").strip()
    name = str(data.get("name") or "").strip()
    classification = str(data.get("classification") or "RESTRICTED").strip().upper()
    filename = str(data.get("filename") or "").strip()
    content = str(data.get("content") or "")
    if not code or not name or not filename:
        return jsonify({"error": "resourceCode, name, and filename are required."}), 400

    safe_name = Path(filename).name
    target = (RESTRICTED_DIR / safe_name).resolve()
    if target.parent != RESTRICTED_DIR:
        return jsonify({"error": "Invalid filename."}), 400
    if not target.exists():
        target.write_text(content or f"Restricted dataset {code}: {name}\n", encoding="utf-8")

    conn = db.get_connection()
    try:
        if conn.execute("SELECT 1 FROM restricted_resources WHERE lower(resource_code) = ?", (code.lower(),)).fetchone():
            return jsonify({"error": "resourceCode already exists."}), 409
        rid = str(uuid.uuid4())
        now_iso = db.utc_now_iso()
        conn.execute(
            "INSERT INTO restricted_resources (id, resource_code, name, classification, storage_path, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (rid, code, name, classification, safe_name, now_iso),
        )
        conn.commit()
        return jsonify({"id": rid, "resource_code": code, "name": name, "classification": classification, "created_at": now_iso}), 201
    finally:
        conn.close()


@data_access_bp.post("/data-access/requests")
@auth.require_auth
def create_access_request():
    if g.current_user["role"] != "Analyst":
        return jsonify({"error": "Only analysts submit restricted data access requests."}), 403
    data = request.get_json(silent=True) or {}
    resource_id = str(data.get("resourceId") or data.get("resource_id") or "").strip()
    reason = str(data.get("reason") or "").strip()
    try:
        duration_hours = int(data.get("requestedDurationHours") or data.get("requested_duration_hours") or 0)
    except (TypeError, ValueError):
        duration_hours = 0

    if not resource_id:
        return jsonify({"error": "resourceId is required."}), 400
    if len(reason) < 20 or len(reason) > 1000:
        return jsonify({"error": "reason must be between 20 and 1000 characters."}), 400
    if duration_hours < 1 or duration_hours > 72:
        return jsonify({"error": "requestedDurationHours must be between 1 and 72."}), 400

    conn = db.get_connection()
    try:
        res_row = conn.execute("SELECT * FROM restricted_resources WHERE id = ?", (resource_id,)).fetchone()
        if not res_row:
            return jsonify({"error": "Restricted resource not found."}), 404
        req_id = f"DAR-{secrets.token_hex(6).upper()}"
        now_iso = db.utc_now_iso()
        conn.execute(
            """
            INSERT INTO data_access_requests (
                id, analyst_id, resource_id, reason, requested_duration_hours, status, requested_at
            ) VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (req_id, g.current_user["id"], resource_id, reason, duration_hours, now_iso),
        )
        db.notify_admins(
            conn,
            "DATA_ACCESS_REQUESTED",
            f"{g.current_user['name']} requested {duration_hours}h access to '{res_row['name']}'.",
            "data_access_request",
            req_id,
        )
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "DATA_ACCESS_REQUESTED", res_row["resource_code"],
            f"Requested {duration_hours}h access", "Low", _client_ip(),
            user_id=g.current_user["id"], entity_type="data_access_request", entity_id=req_id,
        )
        db.publish_sse_event(
            conn, "access_request_created", {"request_id": req_id, "analyst_id": g.current_user["id"], "resource_id": resource_id}
        )
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone())), 201
    finally:
        conn.close()


@data_access_bp.get("/data-access/requests")
@auth.require_auth
def list_access_requests():
    status_f = (request.args.get("status") or "").strip().upper()
    analyst_f = (request.args.get("analystId") or "").strip()
    where = ["1=1"]
    params: List[Any] = []
    if g.current_user["role"] != "Admin":
        where.append("d.analyst_id = ?")
        params.append(g.current_user["id"])
    elif analyst_f:
        where.append("d.analyst_id = ?")
        params.append(analyst_f)
    if status_f and status_f != "ALL":
        where.append("d.status = ?")
        params.append(status_f)

    conn = db.get_connection()
    try:
        expire_and_notify_requests(conn)
        conn.commit()
        rows = conn.execute(
            f"""
            SELECT d.*, r.resource_code, r.name AS resource_name, u.name AS analyst_name, u.username AS analyst_username
            FROM data_access_requests d
            JOIN restricted_resources r ON r.id = d.resource_id
            JOIN users u ON u.id = d.analyst_id
            WHERE {' AND '.join(where)}
            ORDER BY d.requested_at DESC
            LIMIT 200
            """,
            params,
        ).fetchall()
        return jsonify([dict(r) for r in rows]), 200
    finally:
        conn.close()


@data_access_bp.get("/admin/data-access/requests")
@auth.require_admin
def admin_list_access_requests():
    return list_access_requests()


@data_access_bp.post("/admin/data-access/<req_id>/approve")
@auth.require_admin
def approve_access_request(req_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone()
        if not row:
            return jsonify({"error": "Access request not found."}), 404
        if row["analyst_id"] == g.current_user["id"]:
            return jsonify({"error": "Analysts cannot approve their own requests."}), 403
        if row["status"] != "PENDING":
            return jsonify({"error": f"Cannot approve request in status {row['status']}."}), 400

        approved_hours = int(data.get("durationHours") or row["requested_duration_hours"])
        if approved_hours < 1 or approved_hours > int(row["requested_duration_hours"]):
            return jsonify({"error": f"durationHours must be between 1 and {row['requested_duration_hours']}."}), 400

        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = (now_dt + timedelta(hours=approved_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            """
            UPDATE data_access_requests
            SET status = 'APPROVED', decided_by = ?, decided_at = ?, decision_reason = ?,
                approved_from = ?, expires_at = ?
            WHERE id = ?
            """,
            (g.current_user["id"], now_iso, reason, now_iso, expires_iso, req_id),
        )
        db.create_notification(
            conn, row["analyst_id"], "ACCESS_APPROVED", f"Your data access request {req_id} was approved until {expires_iso}.", "data_access_request", req_id
        )
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "DATA_ACCESS_APPROVED", req_id,
            f"Approved {approved_hours}h access" + (f" ({reason})" if reason else ""), "Medium", _client_ip(),
            user_id=g.current_user["id"], entity_type="data_access_request", entity_id=req_id,
        )
        db.publish_sse_event(conn, "access_approved", {"request_id": req_id, "analyst_id": row["analyst_id"]})
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone())), 200
    finally:
        conn.close()


@data_access_bp.post("/admin/data-access/<req_id>/reject")
@auth.require_admin
def reject_access_request(req_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "").strip()
    if not reason:
        return jsonify({"error": "Rejection reason is required."}), 400
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone()
        if not row:
            return jsonify({"error": "Access request not found."}), 404
        if row["status"] != "PENDING":
            return jsonify({"error": f"Cannot reject request in status {row['status']}."}), 400
        now_iso = db.utc_now_iso()
        conn.execute(
            "UPDATE data_access_requests SET status = 'REJECTED', decided_by = ?, decided_at = ?, decision_reason = ? WHERE id = ?",
            (g.current_user["id"], now_iso, reason, req_id),
        )
        db.create_notification(
            conn, row["analyst_id"], "ACCESS_REJECTED", f"Your data access request {req_id} was rejected: {reason}", "data_access_request", req_id
        )
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "DATA_ACCESS_REJECTED", req_id,
            f"Rejected: {reason}", "Low", _client_ip(),
            user_id=g.current_user["id"], entity_type="data_access_request", entity_id=req_id,
        )
        db.publish_sse_event(conn, "access_rejected", {"request_id": req_id, "analyst_id": row["analyst_id"]})
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone())), 200
    finally:
        conn.close()


@data_access_bp.post("/admin/data-access/<req_id>/revoke")
@auth.require_admin
def revoke_access_request(req_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason") or "Revoked by administrator").strip()
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone()
        if not row:
            return jsonify({"error": "Access request not found."}), 404
        now_iso = db.utc_now_iso()
        conn.execute(
            "UPDATE data_access_requests SET status = 'REVOKED', revoked_by = ?, revoked_at = ?, revocation_reason = ? WHERE id = ?",
            (g.current_user["id"], now_iso, reason, req_id),
        )
        db.create_notification(
            conn, row["analyst_id"], "ACCESS_REVOKED", f"Your data access {req_id} was revoked: {reason}", "data_access_request", req_id
        )
        db.add_audit_log(
            conn, g.current_user["name"], g.current_user["role"], "DATA_ACCESS_REVOKED", req_id,
            f"Revoked: {reason}", "Medium", _client_ip(),
            user_id=g.current_user["id"], entity_type="data_access_request", entity_id=req_id,
        )
        db.publish_sse_event(conn, "access_revoked", {"request_id": req_id, "analyst_id": row["analyst_id"]})
        conn.commit()
        return jsonify(dict(conn.execute("SELECT * FROM data_access_requests WHERE id = ?", (req_id,)).fetchone())), 200
    finally:
        conn.close()


def _serve_restricted_file(resource_id: str, action: str):
    conn = db.get_connection()
    try:
        res_row = conn.execute("SELECT * FROM restricted_resources WHERE id = ?", (resource_id,)).fetchone()
        if not res_row:
            return jsonify({"error": "Resource not found."}), 404

        if g.current_user["role"] == "Admin":
            check = {"allowed": True, "request_id": None, "reason": ""}
        else:
            check = _check_user_resource_access(conn, g.current_user["id"], resource_id)

        log_id = f"FAL-{secrets.token_hex(6).upper()}"
        now_iso = db.utc_now_iso()
        ip = _client_ip()
        conn.execute(
            """
            INSERT INTO file_access_logs (id, user_id, resource_id, request_id, action, ip_address, created_at, result, denial_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                log_id,
                g.current_user["id"],
                resource_id,
                check["request_id"],
                action,
                ip,
                now_iso,
                "ALLOWED" if check["allowed"] else "DENIED",
                check["reason"] or None,
            ),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            f"FILE_{action}",
            res_row["resource_code"],
            check["reason"] if not check["allowed"] else f"{action} allowed",
            "High" if not check["allowed"] else "Low",
            ip,
            user_id=g.current_user["id"],
            entity_type="restricted_resource",
            entity_id=resource_id,
            result="SUCCESS" if check["allowed"] else "FAILURE",
        )
        conn.commit()

        if not check["allowed"]:
            return jsonify({"error": check["reason"]}), 403

        safe_path = (RESTRICTED_DIR / Path(res_row["storage_path"]).name).resolve()
        if safe_path.parent != RESTRICTED_DIR or not safe_path.exists():
            return jsonify({"error": "Restricted file is unavailable on storage."}), 404
        return send_file(safe_path, as_attachment=(action == "DOWNLOAD"), download_name=safe_path.name)
    finally:
        conn.close()


@data_access_bp.get("/data-access/resources/<resource_id>/content")
@auth.require_auth
def view_resource_content(resource_id: str):
    return _serve_restricted_file(resource_id, "VIEW")


@data_access_bp.get("/data-access/resources/<resource_id>/download")
@auth.require_auth
def download_resource(resource_id: str):
    return _serve_restricted_file(resource_id, "DOWNLOAD")
