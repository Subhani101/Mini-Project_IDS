"""Health, priority summary, CSV analysis pipeline, admin user management, and settings routes."""

import csv
import io
import json
import secrets
import uuid
from flask import Blueprint, g, jsonify, request
from werkzeug.security import generate_password_hash

import auth
import db
import priority
from detector import Detector
from features import NSL_KDD_FEATURE_NAMES
from monitor_service import monitor_service

system_bp = Blueprint("system", __name__, url_prefix="/api/v1")


@system_bp.get("/health")
def health():
    st = monitor_service.get_status()
    return jsonify(
        {
            "status": "ok",
            "time": db.utc_now_iso(),
            "interface": st["interface"],
            "interface_ip": st["interface_ip"],
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
        }
    )


@system_bp.get("/priority/summary")
@auth.require_auth
def priority_summary():
    st = monitor_service.get_status()
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT priority, attack_type, status FROM alerts").fetchall()
        allowed = int(db.get_setting(conn, "allowed_count", "0") or 0)
    finally:
        conn.close()

    counts = {"High": 0, "Medium": 0, "Low": 0}
    by_type = {"Probe": 0, "DoS": 0, "R2L": 0, "U2R": 0}
    unreviewed = 0
    for r in rows:
        if r["priority"] in counts:
            counts[r["priority"]] += 1
        if r["attack_type"] in by_type:
            by_type[r["attack_type"]] += 1
        if r["status"] == "Unreviewed":
            unreviewed += 1

    return jsonify(
        {
            "High": counts["High"],
            "Medium": counts["Medium"],
            "Low": counts["Low"],
            "total_alerts": len(rows),
            "unreviewed": unreviewed,
            "by_type": by_type,
            "allowed": allowed,
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
            "scope": st["scope"],
            "interface": st["interface"],
            "interface_ip": st["interface_ip"],
        }
    )


@system_bp.get("/stats/badges")
@auth.require_auth
def badge_counts():
    conn = db.get_connection()
    try:
        unreviewed = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'Unreviewed'").fetchone()[0]
        return jsonify({"alertsCount": unreviewed, "notificationsCount": unreviewed})
    finally:
        conn.close()


@system_bp.get("/stats/summary")
@auth.require_auth
def stats_summary():
    summary = priority_summary().get_json()
    return jsonify(
        {
            "unreviewed": summary["unreviewed"],
            "highPriority": summary["High"],
            "attacks": summary["total_alerts"],
            "total": summary["total_alerts"],
            "totalFlows": summary["total_alerts"] + summary["allowed"],
            "byClass": summary["by_type"],
            "monitoring": summary["monitoring"],
            "detector_status": summary["detector_status"],
        }
    )


@system_bp.post("/analyse")
@system_bp.post("/analyse/file")
@auth.require_auth
def analyse_csv():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "CSV file is required."}), 400

    det = Detector()
    if not det.is_loaded():
        return jsonify({"error": "No trained model artifact loaded in backend/models/ (no_detector_loaded)."}), 400

    text = f.read().decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return jsonify({"error": "Row 1: CSV file has no header row."}), 400

    upload_id = "UPL-" + uuid.uuid4().hex[:8].upper()
    predictions = []
    for row_num, row in enumerate(reader, start=1):
        try:
            feats = {}
            for name in NSL_KDD_FEATURE_NAMES:
                raw_val = row.get(name)
                if name in ("protocol_type", "service", "flag"):
                    feats[name] = str(raw_val or ("tcp" if name == "protocol_type" else ("http" if name == "service" else "SF")))
                else:
                    if raw_val is None or raw_val == "":
                        feats[name] = 0
                    else:
                        feats[name] = float(raw_val)
            pred = det.predict(feats)
            predictions.append(
                {
                    "upload_id": upload_id,
                    "row_number": row_num,
                    "label": pred["label"],
                    "confidence": pred["confidence"],
                    "top_features": pred.get("top_features", []),
                    "source_ip": row.get("src_ip", ""),
                    "dest_ip": row.get("dst_ip", ""),
                    "src_port": int(float(row.get("src_port", 0) or 0)),
                    "dst_port": int(float(row.get("dst_port", 0) or 0)),
                    "protocol": str(feats["protocol_type"]).upper(),
                    "flow_start": db.utc_now_iso(),
                }
            )
        except Exception as exc:
            return jsonify({"error": f"Row {row_num}: {exc}"}), 400

    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        res = priority.create_alerts(predictions, med, high, upload_id=upload_id)
        if res["allowed_count"]:
            db.increment_allowed_count(conn, res["allowed_count"])
        ids = db.insert_alerts(conn, res["alerts"])
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        {
            "upload_id": upload_id,
            "filename": f.filename,
            "totalRows": len(predictions),
            "allowed_count": res["allowed_count"],
            "alerts_created": len(ids),
            "detector_status": det.status(),
            "alerts": res["alerts"],
        }
    )


# ── Admin Users & Audit ──
@system_bp.get("/users")
@system_bp.get("/admin/users")
@auth.require_admin
def get_users():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
        return jsonify([db.row_to_user_dict(r) for r in rows]), 200
    finally:
        conn.close()


@system_bp.post("/users")
@system_bp.post("/admin/users")
@auth.require_admin
def create_user():
    from routes.auth_routes import validate_password_policy

    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    name = str(payload.get("name", "")).strip()
    if not email or not name:
        return jsonify({"error": "Name and email are required."}), 400

    requested_role = payload.get("role")
    if requested_role is not None and str(requested_role).strip() != "Analyst":
        return jsonify({"error": "Only Analyst accounts can be created via the API."}), 400
    role = "Analyst"

    raw_password = payload.get("password")
    must_change = 0
    if raw_password is not None and str(raw_password) != "":
        password = str(raw_password)
        pwd_err = validate_password_policy(password)
        if pwd_err:
            return jsonify({"error": pwd_err}), 400
    else:
        password = secrets.token_urlsafe(12) + "A1"
        must_change = 1

    conn = db.get_connection()
    try:
        if db.get_user_by_email(conn, email):
            return jsonify({"error": "A user with this email already exists."}), 409
        uid = f"usr-{secrets.token_hex(4)}"
        conn.execute(
            """
            INSERT INTO users (
                id, name, username, email, password_hash, role, job_title, shift, station,
                gateway, status, mfa_enabled, mfa_confirmed, must_change_password, can_download_reports
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Campus Border Gateway', 'Active', 1, 0, ?, ?)
            """,
            (
                uid,
                name,
                email.split("@")[0],
                email,
                generate_password_hash(password),
                role,
                payload.get("jobTitle") or "SOC Security Analyst",
                payload.get("shift") or "Day Shift (08:00-16:00 UTC)",
                payload.get("station") or "SOC-WORKSTATION",
                must_change,
                1 if payload.get("canDownloadReports") else 0,
            ),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "USER_CREATED",
            email,
            f"Created Analyst account (must_change_password={bool(must_change)})",
            "Low",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
        row = db.get_user_by_id(conn, uid)
        return jsonify(db.row_to_user_dict(row)), 201
    finally:
        conn.close()


@system_bp.put("/users/<user_id>")
@system_bp.patch("/admin/users/<user_id>")
@auth.require_admin
def update_user(user_id: str):
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404

        role = patch.get("role", row["role"])
        status = patch.get("status", row["status"])
        can_dl = 1 if patch.get("canDownloadReports", bool(row["can_download_reports"])) else 0

        if user_id == g.current_user["id"] and status == "Inactive":
            return jsonify({"error": "You cannot disable your own account."}), 400

        conn.execute(
            "UPDATE users SET role = ?, status = ?, can_download_reports = ? WHERE id = ?",
            (role, status, can_dl, user_id),
        )
        if status == "Inactive" and row["status"] != "Inactive":
            db.deactivate_user_sessions(conn, user_id)
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "USER_DISABLED",
                row["email"],
                "Admin disabled user account and revoked active sessions",
                "High",
                request.remote_addr or "127.0.0.1",
            )
        else:
            db.add_audit_log(
                conn,
                g.current_user["name"],
                g.current_user["role"],
                "USER_UPDATE",
                row["email"],
                json.dumps(patch),
                "Low",
                request.remote_addr or "127.0.0.1",
            )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.post("/users/<user_id>/reset-password")
@system_bp.post("/admin/users/<user_id>/reset-password")
@auth.require_admin
def reset_user_password(user_id: str):
    from routes.auth_routes import issue_password_reset

    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404
        issue_password_reset(
            conn,
            row,
            g.current_user["name"],
            g.current_user["role"],
            request.remote_addr or "127.0.0.1",
        )
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.post("/users/<user_id>/reset-mfa")
@system_bp.post("/admin/users/<user_id>/reset-mfa")
@auth.require_admin
def reset_user_mfa(user_id: str):
    conn = db.get_connection()
    try:
        row = db.get_user_by_id(conn, user_id)
        if not row:
            return jsonify({"error": "User not found."}), 404
        conn.execute(
            """
            UPDATE users
            SET mfa_secret = NULL,
                mfa_secret_pending = NULL,
                mfa_confirmed = 0,
                last_totp_counter = NULL
            WHERE id = ?
            """,
            (user_id,),
        )
        db.deactivate_user_sessions(conn, user_id)
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MFA_RESET",
            row["email"],
            "Admin reset authenticator MFA and revoked active sessions",
            "Medium",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
        return jsonify({"success": True}), 200
    finally:
        conn.close()


@system_bp.get("/admin/audit")
@auth.require_admin
def get_audit_logs():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 200").fetchall()
        return jsonify([dict(r) for r in rows])
    finally:
        conn.close()


# ── System Settings ──
@system_bp.get("/settings")
@auth.require_admin
def get_settings():
    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        iface = db.get_setting(conn, "monitor_interface", "")
    finally:
        conn.close()
    return jsonify({"medium_threshold": med, "high_threshold": high, "monitor_interface": iface})


@system_bp.put("/settings")
@auth.require_admin
def save_settings():
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        cur_med, cur_high = db.get_thresholds(conn)
        med, high = priority.validate_thresholds(
            patch.get("medium_threshold", cur_med),
            patch.get("high_threshold", cur_high),
        )
        db.set_setting(conn, "medium_threshold", med)
        db.set_setting(conn, "high_threshold", high)
        conn.commit()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        conn.close()
    return jsonify({"medium_threshold": med, "high_threshold": high})
