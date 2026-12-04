"""Health, priority summary, and real CSV analysis pipeline routes."""

import csv
import io
import uuid
from flask import Blueprint, jsonify, request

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
