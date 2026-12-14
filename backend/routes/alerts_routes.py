"""Alerts listing (ranked, paginated), detail, and review routes (no Quarantine/Block)."""

from flask import Blueprint, g, jsonify, request

import auth
import db
import priority
from detector import Detector

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1/alerts")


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

    f_prio = (request.args.get("priority") or "").strip()
    f_type = (request.args.get("attack_type") or request.args.get("type") or "").strip()
    f_status = (request.args.get("status") or "").strip()
    f_search = (request.args.get("search") or "").strip().lower()

    where_clauses = ["1=1"]
    params = []

    if f_prio and f_prio.lower() != "all":
        where_clauses.append("lower(priority) = ?")
        params.append(f_prio.lower())
    if f_type and f_type.lower() != "all":
        where_clauses.append("lower(attack_type) = ?")
        params.append(f_type.lower())
    if f_status and f_status.lower() != "all":
        where_clauses.append("lower(status) = ?")
        params.append(f_status.lower())
    if f_search:
        where_clauses.append("(lower(source_ip) LIKE ? OR lower(dest_ip) LIKE ? OR lower(attack_type) LIKE ? OR CAST(id AS TEXT) LIKE ?)")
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
        alerts = [db.row_to_alert_dict(r) for r in rows]
    finally:
        conn.close()

    detector_status = Detector().status()
    return jsonify(
        {
            "alerts": alerts,
            "total": total,
            "page": page,
            "perPage": per_page,
            "detector_status": detector_status,
        }
    )


@alerts_bp.get("/<int:alert_id>")
@auth.require_auth
def get_alert(alert_id: int):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": f"Alert {alert_id} not found."}), 404
        return jsonify(db.row_to_alert_dict(row))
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
                    "status": "Unreviewed",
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
            request.remote_addr or "127.0.0.1",
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(new_id),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (new_id,)).fetchone()
        return jsonify(db.row_to_alert_dict(row)), 201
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
            "UPDATE alerts SET status = 'Confirmed', needs_review = 0, analyst_note = ? WHERE id = ?",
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
            request.remote_addr or "127.0.0.1",
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        payload = db.row_to_alert_dict(updated)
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
            request.remote_addr or "127.0.0.1",
            user_id=g.current_user["id"],
            entity_type="alert",
            entity_id=str(alert_id),
        )
        conn.commit()
        return jsonify({"revoked": alert_id}), 200
    finally:
        conn.close()
