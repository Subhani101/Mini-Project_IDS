"""Alerts listing, detail, explanation, review, quarantine, and admin revoke routes."""

import json
from flask import Blueprint, g, jsonify, request

import auth
import db
from detection_engine import PRIORITY_ORDER

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1/alerts")


@alerts_bp.get("")
@auth.require_auth
def list_alerts():
    f_type = request.args.get("type") or request.args.get("attackType") or "all"
    f_prio = request.args.get("priority") or "all"
    f_status = request.args.get("status") or "all"
    f_method = request.args.get("method") or "all"
    f_source = request.args.get("source") or "all"
    f_search = (request.args.get("search") or "").strip().lower()
    include_info = request.args.get("include_informational", "false").lower() == "true"

    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM alerts WHERE lower(attack_type) != 'normal' ORDER BY timestamp DESC").fetchall()
        items = [db.row_to_alert_dict(r) for r in rows]
    finally:
        conn.close()

    # Exclude Informational unless explicitly requested via filter
    if f_prio != "Informational" and not include_info:
        items = [a for a in items if a["priority"] != "Informational"]

    if f_type and f_type != "all":
        items = [a for a in items if a["attack_type"].lower() == f_type.lower() or a["category"].lower() == f_type.lower()]
    if f_prio and f_prio != "all":
        items = [a for a in items if a["priority"].lower() == f_prio.lower()]
    if f_status and f_status != "all":
        items = [a for a in items if a["review_status"].lower() == f_status.lower()]
    if f_method and f_method != "all":
        items = [a for a in items if a["detection_method"].lower() == f_method.lower()]
    if f_source and f_source != "all":
        items = [a for a in items if a["source"].lower() == f_source.lower()]
    if f_search:
        items = [
            a
            for a in items
            if f_search in a["id"].lower()
            or f_search in a["src_ip"].lower()
            or f_search in a["dst_ip"].lower()
            or f_search in a["category"].lower()
            or f_search in a["evidence"].lower()
        ]

    items.sort(key=lambda a: (PRIORITY_ORDER.get(a["priority"], 0), a["timestamp"]), reverse=True)
    return jsonify(items)


@alerts_bp.get("/<alert_id>")
@auth.require_auth
def get_alert(alert_id: str):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": "Alert not found."}), 404
        alert = db.row_to_alert_dict(row)
        rel_rows = conn.execute(
            "SELECT id, timestamp, category, priority, review_status FROM alerts WHERE (src_ip = ? OR dst_ip = ?) AND id != ? ORDER BY timestamp DESC LIMIT 5",
            (alert["src_ip"], alert["dst_ip"], alert_id),
        ).fetchall()
        alert["related_alerts"] = [dict(r) for r in rel_rows]
        return jsonify(alert)
    finally:
        conn.close()


@alerts_bp.get("/<alert_id>/explanation")
@auth.require_auth
def get_explanation(alert_id: str):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": "Alert not found."}), 404
        return jsonify(
            {
                "method": row["explanation_method"] or "Rule-based",
                "features": json.loads(row["explanation_json"] or "[]"),
                "evidence_items": json.loads(row["evidence_items_json"] or "[]"),
            }
        )
    finally:
        conn.close()


@alerts_bp.post("/<alert_id>/review")
@auth.require_auth
def review_alert(alert_id: str):
    data = request.get_json(silent=True) or {}
    decision = data.get("decision")
    reason = str(data.get("reason") or data.get("note") or "").strip()

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": "Alert not found."}), 404

        new_status = row["review_status"]
        audit_action = "ALERT_NOTE_SAVED"
        if decision in ("confirm", "Confirmed Attack", "Confirmed"):
            new_status = "Confirmed"
            audit_action = "ALERT_CONFIRM"
        elif decision in ("false_positive", "False Positive", "False positive"):
            new_status = "False Positive"
            audit_action = "ALERT_FALSE_POSITIVE"
        elif decision in ("needs_investigation", "Needs more investigation", "Needs investigation"):
            new_status = "Needs more investigation"
            audit_action = "ALERT_NEEDS_INVESTIGATION"
        # Note-only save preserves existing review_status without changing it.

        new_note = reason if reason != "" else row["analyst_note"]
        conn.execute(
            "UPDATE alerts SET review_status = ?, analyst_note = ? WHERE id = ?",
            (new_status, new_note, alert_id),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            audit_action,
            alert_id,
            reason or f"Status: {new_status}",
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(db.row_to_alert_dict(updated))
    finally:
        conn.close()


@alerts_bp.post("/<alert_id>/quarantine")
@auth.require_auth
def quarantine_alert(alert_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "")).strip()
    if not reason:
        return jsonify({"error": "A reason is required for Emergency Quarantine."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": "Alert not found."}), 404
        conn.execute("UPDATE alerts SET review_status = 'Quarantined' WHERE id = ?", (alert_id,))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "EMERGENCY_QUARANTINE", alert_id, reason, "High")
        conn.commit()
        updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return jsonify(db.row_to_alert_dict(updated))
    finally:
        conn.close()


@alerts_bp.delete("/<alert_id>")
@auth.require_admin
def revoke_alert(alert_id: str):
    data = request.get_json(silent=True) or {}
    reason = str(data.get("reason", "")).strip()
    if not reason:
        return jsonify({"error": "A reason is required to revoke an event."}), 400

    conn = db.get_connection()
    try:
        row = conn.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            return jsonify({"error": "Alert not found."}), 404
        conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "ALERT_REVOKE", alert_id, reason, "Medium")
        conn.commit()
        return jsonify({"revoked": alert_id})
    finally:
        conn.close()
