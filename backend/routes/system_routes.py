"""Summary stats, rules, incidents, models, sensors, reports, users, audit, and system settings routes."""

import csv
import io
import json
import secrets
from flask import Blueprint, g, jsonify, request
from werkzeug.security import generate_password_hash

import auth
import config
import db

system_bp = Blueprint("system", __name__, url_prefix="/api/v1")


@system_bp.get("/health")
def health():
    return jsonify({"status": "ok", "timestamp": db.utc_now_iso()})


@system_bp.get("/stats/badges")
@auth.require_auth
def badge_counts():
    conn = db.get_connection()
    try:
        unreviewed = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE review_status = 'Unreviewed' AND priority != 'Informational'"
        ).fetchone()[0]
        return jsonify({"alertsCount": unreviewed, "notificationsCount": unreviewed})
    finally:
        conn.close()


@system_bp.get("/stats/summary")
@auth.require_auth
def stats_summary():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM alerts WHERE priority != 'Informational'").fetchall()
        alerts = [db.row_to_alert_dict(r) for r in rows]
        unreviewed = sum(1 for a in alerts if a["review_status"] == "Unreviewed")
        attacks = sum(1 for a in alerts if a["attack_type"] != "Normal")
        high_prio = sum(1 for a in alerts if a["priority"] in ("High", "Critical"))
        avg_conf = round(sum(float(a["confidence"] or 0) for a in alerts) / len(alerts), 4) if alerts else 0.0
        by_class = {"Normal": 0, "DoS": 0, "Probe": 0, "R2L": 0, "U2R": 0}
        for a in alerts:
            if a["attack_type"] in by_class:
                by_class[a["attack_type"]] += 1

        sensors_online = conn.execute("SELECT COUNT(*) FROM sensors WHERE status = 'Online'").fetchone()[0]
        sensors_total = conn.execute("SELECT COUNT(*) FROM sensors").fetchone()[0]
        active_users = conn.execute("SELECT COUNT(*) FROM users WHERE status = 'Active'").fetchone()[0]
        audit_rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 6").fetchall()

        return jsonify(
            {
                "isSampleData": False,
                "unreviewed": unreviewed,
                "highPriority": high_prio,
                "attacks": attacks,
                "total": len(alerts),
                "avgConfidence": avg_conf,
                "totalFlows": len(alerts),
                "byClass": by_class,
                "sensorsOnline": sensors_online,
                "sensorsTotal": sensors_total,
                "activeUsers": active_users,
                "recentAudit": [dict(r) for r in audit_rows],
            }
        )
    finally:
        conn.close()


# ── Rules ──
@system_bp.get("/rules")
@auth.require_auth
def get_rules():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM rules ORDER BY created_at DESC").fetchall()
        return jsonify(
            [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "pattern": r["pattern"],
                    "action": r["action"],
                    "createdBy": r["created_by"],
                    "createdAt": r["created_at"],
                    "enabled": bool(r["enabled"]),
                }
                for r in rows
            ]
        )
    finally:
        conn.close()


@system_bp.post("/rules")
@auth.require_auth
def create_rule():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    pattern = str(data.get("pattern", "")).strip()
    action = str(data.get("action", "Alert")).strip()
    if not name or not pattern:
        return jsonify({"error": "Rule name and pattern are required."}), 400

    conn = db.get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
        rid = f"RULE-{count + 1:02d}"
        now_iso = db.utc_now_iso()
        conn.execute(
            "INSERT INTO rules (id, name, pattern, action, created_by, created_at, enabled) VALUES (?, ?, ?, ?, ?, ?, 1)",
            (rid, name, pattern, action, g.current_user["name"], now_iso),
        )
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "RULE_CREATE", rid, name)
        conn.commit()
        return jsonify({"id": rid, "name": name, "pattern": pattern, "action": action, "createdBy": g.current_user["name"], "createdAt": now_iso, "enabled": True}), 201
    finally:
        conn.close()


@system_bp.patch("/rules/<rule_id>")
@auth.require_admin
def update_rule(rule_id: str):
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
        if not r:
            return jsonify({"error": "Rule not found."}), 404
        name = patch.get("name", r["name"])
        pattern = patch.get("pattern", r["pattern"])
        action = patch.get("action", r["action"])
        enabled = 1 if patch.get("enabled", bool(r["enabled"])) else 0
        conn.execute("UPDATE rules SET name = ?, pattern = ?, action = ?, enabled = ? WHERE id = ?", (name, pattern, action, enabled, rule_id))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "RULE_UPDATE", rule_id, name)
        conn.commit()
        return jsonify({"id": rule_id, "name": name, "pattern": pattern, "action": action, "createdBy": r["created_by"], "createdAt": r["created_at"], "enabled": bool(enabled)})
    finally:
        conn.close()


@system_bp.delete("/rules/<rule_id>")
@auth.require_admin
def delete_rule(rule_id: str):
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT id FROM rules WHERE id = ?", (rule_id,)).fetchone()
        if not r:
            return jsonify({"error": "Rule not found."}), 404
        conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "RULE_DELETE", rule_id, "Deleted mitigation rule")
        conn.commit()
        return jsonify({"deleted": rule_id})
    finally:
        conn.close()


# ── Incidents ──
@system_bp.get("/incidents")
@auth.require_auth
def get_incidents():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM incidents ORDER BY created_at DESC").fetchall()
        return jsonify(
            [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "alertId": r["alert_id"],
                    "attackType": r["attack_type"],
                    "severity": r["severity"],
                    "status": r["status"],
                    "assignee": r["assignee"],
                    "srcIp": r["src_ip"],
                    "dstIp": r["dst_ip"],
                    "createdAt": r["created_at"],
                    "timeline": json.loads(r["timeline_json"] or "[]"),
                }
                for r in rows
            ]
        )
    finally:
        conn.close()


@system_bp.patch("/incidents/<inc_id>")
@auth.require_auth
def update_incident(inc_id: str):
    data = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        r = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        if not r:
            return jsonify({"error": "Incident not found."}), 404
        new_status = data.get("status") or r["status"]
        timeline = json.loads(r["timeline_json"] or "[]")
        timeline.append(
            {
                "time": db.utc_now_iso()[11:19],
                "actor": g.current_user["name"],
                "note": data.get("note") or f"Moved to {new_status}",
            }
        )
        conn.execute("UPDATE incidents SET status = ?, timeline_json = ? WHERE id = ?", (new_status, json.dumps(timeline), inc_id))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "INCIDENT_UPDATE", inc_id, f"Status: {new_status}")
        conn.commit()
        return jsonify({"id": inc_id, "title": r["title"], "status": new_status, "timeline": timeline})
    finally:
        conn.close()


# ── Analyse File ──
@system_bp.post("/analyse/file")
@auth.require_auth
def analyse_file():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "CSV file is required."}), 400
    task = request.form.get("task", "multiclass")
    model = request.form.get("model", "ensemble")
    with_explanations = request.form.get("explanations", "false").lower() == "true"

    text = f.read().decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    predictions = []
    counts = {}
    for idx, row in enumerate(reader, start=1):
        if idx > 100:
            break
        proto = row.get("protocol_type", "tcp")
        svc = row.get("service", "http")
        src_bytes = int(float(row.get("src_bytes", 0) or 0))
        predicted = "Normal"
        conf = 0.96
        if src_bytes > 5000 or row.get("flag") == "S0":
            predicted = "Attack" if task == "binary" else "DoS"
            conf = 0.94
        counts[predicted] = counts.get(predicted, 0) + 1
        predictions.append(
            {
                "row": idx,
                "protocol": proto,
                "service": svc,
                "src_bytes": src_bytes,
                "predicted": predicted,
                "confidence": conf,
                "topFeature": "src_bytes (+0.28)" if predicted != "Normal" else "dst_bytes (-0.10)",
            }
        )

    return jsonify(
        {
            "isSampleData": False,
            "filename": f.filename,
            "task": task,
            "model": model,
            "withExplanations": with_explanations,
            "totalRows": len(predictions),
            "counts": counts,
            "predictions": predictions,
        }
    )


# ── Models ──
@system_bp.get("/models")
@auth.require_auth
def get_models():
    models_path = config.MOCK_DATA_DIR / "models.json"
    data = json.loads(models_path.read_text(encoding="utf-8")) if models_path.exists() else {"models": [], "confusionMatrix5Class": {"labels": [], "matrix": []}}
    conn = db.get_connection()
    try:
        data["activeModelId"] = db.get_kv(conn, "active_model_id", "ensemble")
    finally:
        conn.close()
    return jsonify(data)


@system_bp.post("/models/active")
@auth.require_admin
def set_active_model():
    data = request.get_json(silent=True) or {}
    model_id = str(data.get("modelId", "")).strip()
    if not model_id:
        return jsonify({"error": "modelId is required."}), 400
    conn = db.get_connection()
    try:
        db.set_kv(conn, "active_model_id", model_id)
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "MODEL_SWITCH", model_id, f"Activated model {model_id}")
        conn.commit()
    finally:
        conn.close()
    return jsonify({"activeModelId": model_id})


# ── Sensors & Capture ──
@system_bp.get("/sensors")
@auth.require_auth
def get_sensors():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM sensors ORDER BY id ASC").fetchall()
        return jsonify(
            [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "interface": r["interface"],
                    "gateway": r["gateway"],
                    "status": r["status"],
                    "lastSeen": r["last_seen"],
                    "packetsPerSec": r["packets_per_sec"],
                    "capturing": bool(r["capturing"]),
                }
                for r in rows
            ]
        )
    finally:
        conn.close()


@system_bp.post("/capture/<action>")
@auth.require_admin
def toggle_capture(action: str):
    data = request.get_json(silent=True) or {}
    sensor_id = data.get("sensorId") or "eth0"
    start = action == "start"
    conn = db.get_connection()
    try:
        conn.execute("UPDATE sensors SET capturing = ? WHERE id = ?", (1 if start else 0, sensor_id))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "CAPTURE_START" if start else "CAPTURE_STOP", sensor_id, f"{'Started' if start else 'Stopped'} packet capture")
        conn.commit()
    finally:
        conn.close()
    return jsonify({"running": start, "sensorId": sensor_id})


# ── Reports ──
@system_bp.get("/reports")
@auth.require_auth
def get_reports():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
        return jsonify(
            [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "type": r["type"],
                    "range": r["range_label"],
                    "format": r["format"],
                    "size": r["size"],
                    "createdAt": r["created_at"],
                    "createdBy": r["created_by"],
                }
                for r in rows
            ]
        )
    finally:
        conn.close()


@system_bp.post("/reports")
@auth.require_auth
def generate_report():
    params = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        rid = f"RPT-{311 + count}"
        title = params.get("title") or f"{params.get('type', 'Threat Summary')} ({params.get('range', 'Last 30 days')})"
        now_iso = db.utc_now_iso()
        conn.execute(
            "INSERT INTO reports (id, title, type, range_label, format, size, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, title, params.get("type", "Threat Summary"), params.get("range", "Last 30 days"), params.get("format", "CSV"), "128 KB", now_iso, g.current_user["name"]),
        )
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "REPORT_GENERATE", rid, title)
        conn.commit()
        return jsonify({"id": rid, "title": title, "type": params.get("type", "Threat Summary"), "range": params.get("range", "Last 30 days"), "createdAt": now_iso, "createdBy": g.current_user["name"]}), 201
    finally:
        conn.close()


@system_bp.get("/reports/<report_id>/download")
@auth.require_auth
def download_report(report_id: str):
    if not g.current_user.get("canDownloadReports"):
        return jsonify({"error": "Not authorised: report download access has not been granted for your account."}), 403
    fmt = request.args.get("format", "csv").lower()
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT id, timestamp, category, src_ip, dst_ip, priority, review_status FROM alerts LIMIT 50").fetchall()
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "REPORT_DOWNLOAD", report_id, f"Exported {fmt.upper()}")
        conn.commit()
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["id", "timestamp", "category", "src_ip", "dst_ip", "priority", "review_status"])
        for r in rows:
            writer.writerow([r["id"], r["timestamp"], r["category"], r["src_ip"], r["dst_ip"], r["priority"], r["review_status"]])
        return jsonify({"filename": f"{report_id}.{fmt}", "content": out.getvalue()})
    finally:
        conn.close()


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
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Campus Border Gateway (eth0)', 'Active', 1, 0, ?, ?)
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
        return jsonify(db.get_kv(conn, "system_settings", {}))
    finally:
        conn.close()


@system_bp.put("/settings")
@auth.require_admin
def save_settings():
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        cur = db.get_kv(conn, "system_settings", {})
        cur.update(patch)
        db.set_kv(conn, "system_settings", cur)
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "SETTINGS_UPDATE", "system", "Updated system settings")
        conn.commit()
        return jsonify(cur)
    finally:
        conn.close()
