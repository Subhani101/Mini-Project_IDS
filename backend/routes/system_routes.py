"""Health, priority summary, CSV analysis pipeline, admin user management, and settings routes."""

import csv
import io
import json
import secrets
import time
import uuid
from flask import Blueprint, g, jsonify, request
from werkzeug.security import generate_password_hash

import auth
import config
import db
import detector
import nids_security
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


def _cutoff_iso_for_range(range_label: str) -> str:
    seconds_map = {
        "15m": 15 * 60,
        "1h": 60 * 60,
        "24h": 24 * 60 * 60,
        "7d": 7 * 24 * 60 * 60,
    }
    secs = seconds_map.get(str(range_label or "24h").lower(), 24 * 60 * 60)
    return db.utc_now_iso(time.time() - secs)


@system_bp.get("/stats/summary")
@auth.require_auth
def stats_summary():
    range_label = request.args.get("range", "24h")
    cutoff = _cutoff_iso_for_range(range_label)
    st = monitor_service.get_status()
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT priority, attack_type, status, confidence, created_at FROM alerts WHERE created_at >= ?",
            (cutoff,),
        ).fetchall()
        allowed = int(db.get_setting(conn, "allowed_count", "0") or 0)
        active_users = conn.execute("SELECT COUNT(*) FROM users WHERE status = 'Active'").fetchone()[0]
        recent_audit = [
            dict(r)
            for r in conn.execute("SELECT action, actor, timestamp FROM audit_logs ORDER BY timestamp DESC LIMIT 3").fetchall()
        ]
    finally:
        conn.close()

    by_class = {"Probe": 0, "DoS": 0, "R2L": 0, "U2R": 0}
    high_prio = 0
    unreviewed = 0
    conf_sum = 0.0
    for r in rows:
        if r["priority"] == "High":
            high_prio += 1
        if r["attack_type"] in by_class:
            by_class[r["attack_type"]] += 1
        if r["status"] == "Unreviewed":
            unreviewed += 1
        conf_sum += float(r["confidence"] or 0.0)

    total_alerts = len(rows)
    avg_conf = (conf_sum / total_alerts) if total_alerts else 0.0
    live_flows = int(st.get("flows", 0))
    total_flows = max(live_flows, total_alerts + allowed)
    return jsonify(
        {
            "range": range_label,
            "unreviewed": unreviewed,
            "highPriority": high_prio,
            "attacks": total_alerts,
            "total": total_alerts,
            "totalFlows": total_flows,
            "packets": int(st.get("packets", 0)),
            "avgConfidence": round(avg_conf, 4),
            "byClass": by_class,
            "activeUsers": active_users,
            "recentAudit": recent_audit,
            "monitoring": st["monitoring"],
            "detector_status": st["detector_status"],
        }
    )


@system_bp.get("/stats/timeseries")
@auth.require_auth
def stats_timeseries():
    range_label = request.args.get("range", "24h")
    cutoff = _cutoff_iso_for_range(range_label)
    conn = db.get_connection()
    try:
        rows = conn.execute(
            "SELECT attack_type, created_at FROM alerts WHERE created_at >= ? ORDER BY created_at ASC",
            (cutoff,),
        ).fetchall()
    finally:
        conn.close()

    buckets = {}
    for r in rows:
        ts = str(r["created_at"] or "")
        label = ts[:16].replace("T", " ") if range_label in ("15m", "1h") else ts[:13].replace("T", " ") + ":00"
        if label not in buckets:
            buckets[label] = {"time": label, "total": 0, "DoS": 0, "Probe": 0, "R2L": 0, "U2R": 0}
        buckets[label]["total"] += 1
        if r["attack_type"] in buckets[label]:
            buckets[label][r["attack_type"]] += 1

    return jsonify({"range": range_label, "buckets": list(buckets.values())}), 200


@system_bp.get("/models")
@auth.require_auth
def get_models():
    artifacts = []
    if detector.MODELS_DIR.exists():
        for f in sorted(detector.MODELS_DIR.iterdir()):
            if f.is_file() and f.suffix.lower() in (".pkl", ".joblib", ".pt", ".onnx"):
                artifacts.append({"name": f.name, "sizeBytes": f.stat().st_size, "location": "backend/models"})

    det = Detector()
    if det._allow_ml_registry and det.ml_models_dir.exists():
        for f in sorted(det.ml_models_dir.iterdir()):
            if f.is_file() and f.suffix.lower() in (".pkl", ".joblib", ".pt", ".onnx"):
                artifacts.append({"name": f.name, "sizeBytes": f.stat().st_size, "location": "ml/models"})

    metrics_by_name = {}
    if detector.ML_REPORTS_METRICS_PATH.exists():
        try:
            raw_metrics = json.loads(detector.ML_REPORTS_METRICS_PATH.read_text(encoding="utf-8"))
            if isinstance(raw_metrics, list):
                metrics_by_name = {item.get("name"): item for item in raw_metrics if isinstance(item, dict)}
        except Exception:
            metrics_by_name = {}

    metric_keys = {
        "random-forest": ("RF 5-Class", "RF Binary", "RF 5-Class (5-Fold CV)"),
        "xgboost": ("XGB 5-Class", "XGB Binary", "XGB 5-Class (5-Fold CV)"),
        "lstm": ("LSTM 5-Class", "LSTM Binary", None),
        "transformer": ("Transformer 5-Class", "Transformer Binary", None),
    }

    models_payload = []
    any_trained = False
    for model_id, spec in detector.MODEL_SPECS.items():
        avail = detector.is_ml_model_available(model_id, scope="5class", ml_models_dir=det.ml_models_dir) if det._allow_ml_registry else {"available": False, "reason": "Isolated models directory"}
        is_trained = bool(avail.get("available"))
        if is_trained:
            any_trained = True

        m5_key, mbin_key, mcv_key = metric_keys[model_id]
        m5 = metrics_by_name.get(m5_key) or {}
        mbin = metrics_by_name.get(mbin_key) or {}
        mcv = metrics_by_name.get(mcv_key) if mcv_key else None

        models_payload.append(
            {
                "id": model_id,
                "name": spec["name"],
                "family": spec["family"],
                "status": "Trained (Ready)" if is_trained else f"Unavailable ({avail.get('reason', 'Not Trained')})",
                "trained": is_trained,
                "explainer": spec["explainer"],
                "accuracy": round(float(m5["accuracy"]), 4) if m5.get("accuracy") is not None else None,
                "precision": None,
                "recall": None,
                "f1": round(float(m5["macro_f1"]), 4) if m5.get("macro_f1") is not None else None,
                "macroF1": round(float(m5["macro_f1"]), 4) if m5.get("macro_f1") is not None else None,
                "perClassF1": m5.get("per_class_f1") or {},
                "binaryMetrics": {
                    "accuracy": round(float(mbin["accuracy"]), 4) if mbin.get("accuracy") is not None else None,
                    "macroF1": round(float(mbin["macro_f1"]), 4) if mbin.get("macro_f1") is not None else None,
                    "fpr": round(float(mbin["fpr"]), 4) if mbin.get("fpr") is not None else None,
                } if mbin else None,
                "cvMetrics": {
                    "accuracy": round(float(mcv["accuracy"]), 4) if mcv.get("accuracy") is not None else None,
                    "macroF1": round(float(mcv["macro_f1"]), 4) if mcv.get("macro_f1") is not None else None,
                    "perClassF1": mcv.get("per_class_f1") or {},
                } if mcv else None,
                "dataset": spec["dataset"],
                "description": spec["description"],
            }
        )

    conn = db.get_connection()
    try:
        saved_active = db.get_setting(conn, "active_model_id", "")
    finally:
        conn.close()

    active_id = detector.resolve_model_id(saved_active) or det.active_model_id()

    return jsonify(
        {
            "activeModelId": active_id,
            "detectorStatus": det.status(),
            "trainedArtifacts": artifacts,
            "models": models_payload,
            "datasets": [
                {
                    "id": "nsl-kdd",
                    "name": "NSL-KDD",
                    "status": "Evaluated (KDDTrain / KDDTest)" if any_trained else "Planned Benchmark",
                    "classes": ["Normal", "DoS", "Probe", "R2L", "U2R"],
                    "features": 41,
                }
            ],
        }
    ), 200


@system_bp.post("/models/active")
@system_bp.put("/models/<path:path_model_id>/activate")
@auth.require_admin
def set_active_model(path_model_id: str = ""):
    data = request.get_json(silent=True) or {}
    raw_id = (path_model_id or str(data.get("modelId", ""))).strip()
    if not raw_id:
        return jsonify({"error": "modelId is required."}), 400

    canonical = detector.resolve_model_id(raw_id)
    if not canonical:
        return jsonify({"error": f"Unknown modelId '{raw_id}'."}), 400

    if canonical not in ("rule-based", "ensemble"):
        avail = detector.is_ml_model_available(canonical, scope="5class")
        if not avail.get("available"):
            return jsonify({"error": avail.get("reason", f"Model '{canonical}' is not available.")}), 400

    conn = db.get_connection()
    try:
        db.set_setting(conn, "active_model_id", canonical)
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MODEL_SWITCH",
            canonical,
            f"Updated active model preference to {canonical}",
            "Low",
            request.remote_addr or "127.0.0.1",
        )
        conn.commit()
    finally:
        conn.close()

    monitor_service._detector.reload(force=True)
    return jsonify(
        {
            "success": True,
            "activeModelId": canonical,
            "detector_status": monitor_service._detector.status(),
        }
    ), 200


@system_bp.post("/contact")
def submit_contact():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip()
    subject = str(data.get("subject", "")).strip()
    message = str(data.get("message", "")).strip()

    if not name or not email or not subject or not message:
        return jsonify({"error": "Name, email, subject, and message are required."}), 400
    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(message) < 10:
        return jsonify({"error": "Message must be at least 10 characters."}), 400

    now = time.time()
    ip = request.remote_addr or "127.0.0.1"
    conn = db.get_connection()
    try:
        count, oldest = db.count_recent_ip_attempts(conn, ip, config.IP_RATE_WINDOW_SECONDS, now, kind="contact")
        if count >= 10 and oldest is not None:
            retry_after = max(1, int((oldest + config.IP_RATE_WINDOW_SECONDS) - now))
            return jsonify({"error": "Too many enquiries submitted. Please try again later.", "retryAfter": retry_after}), 429

        db.record_ip_attempt(conn, ip, now, success=1, kind="contact")
        cid = f"CNT-{secrets.token_hex(4).upper()}"
        conn.execute(
            "INSERT INTO contact_submissions (id, name, email, subject, message, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cid, name[:120], email[:160], subject[:160], message[:2000], ip, db.utc_now_iso(now)),
        )
        db.add_audit_log(conn, name[:80], "Public", "CONTACT_SUBMIT", email[:120], f"Subject: {subject[:80]}", "Low", ip)
        conn.commit()
        return jsonify({"success": True, "id": cid, "message": "Your enquiry has been recorded."}), 201
    finally:
        conn.close()


@system_bp.post("/analyse")
@system_bp.post("/analyse/file")
@auth.require_auth
def analyse_csv():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "CSV file is required."}), 400

    raw_model = (request.form.get("model") or "").strip()
    requested_model_id = None
    if raw_model:
        requested_model_id = detector.resolve_model_id(raw_model)
        if not requested_model_id or requested_model_id == "rule-based":
            return jsonify({"error": f"Unsupported ML model '{raw_model}'."}), 400

    task_scope = detector.normalize_scope(request.form.get("task") or request.form.get("scope"))
    raw_explain = request.form.get("explanations", request.form.get("shap", "true"))
    with_explanations = str(raw_explain).strip().lower() not in ("false", "0", "no")

    det = Detector()
    if not det.is_loaded() and not (requested_model_id and det._allow_ml_registry and det.ml_models_dir.exists()):
        return jsonify({"error": "No trained model artifact loaded in backend/models/ (no_detector_loaded)."}), 400

    text = f.read().decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return jsonify({"error": "Row 1: CSV file has no header row."}), 400

    upload_id = "UPL-" + uuid.uuid4().hex[:8].upper()
    parsed_rows = []
    meta_rows = []
    now_iso = db.utc_now_iso()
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
            parsed_rows.append(feats)
            meta_rows.append(
                {
                    "row_number": row_num,
                    "source_ip": row.get("src_ip", ""),
                    "dest_ip": row.get("dst_ip", ""),
                    "src_port": int(float(row.get("src_port", 0) or 0)),
                    "dst_port": int(float(row.get("dst_port", 0) or 0)),
                    "protocol": str(feats["protocol_type"]).upper(),
                    "service": feats["service"],
                    "flow_start": now_iso,
                }
            )
        except Exception as exc:
            return jsonify({"error": f"Row {row_num}: {exc}"}), 400

    if not parsed_rows:
        return jsonify({"error": "CSV file contains no data rows."}), 400

    t0 = time.perf_counter()
    try:
        preds = det.predict_batch(
            parsed_rows,
            model_id=requested_model_id,
            scope=task_scope,
            explain=with_explanations,
        )
    except detector.DetectorNotLoadedError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Inference failed: {exc}"}), 500
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    predictions = []
    class_counts = {}
    for meta, pred in zip(meta_rows, preds):
        lbl = pred["label"]
        class_counts[lbl] = class_counts.get(lbl, 0) + 1
        predictions.append(
            {
                "upload_id": upload_id,
                "row_number": meta["row_number"],
                "label": lbl,
                "confidence": pred["confidence"],
                "top_features": pred.get("top_features", []),
                "explainer": pred.get("explainer", ""),
                "source_ip": meta["source_ip"],
                "dest_ip": meta["dest_ip"],
                "src_port": meta["src_port"],
                "dst_port": meta["dst_port"],
                "protocol": meta["protocol"],
                "service": meta["service"],
                "flow_start": meta["flow_start"],
            }
        )

    conn = db.get_connection()
    try:
        med, high = db.get_thresholds(conn)
        res = priority.create_alerts(predictions, med, high, upload_id=upload_id)
        if res["allowed_count"]:
            db.increment_allowed_count(conn, res["allowed_count"])
        ids = db.insert_alerts(conn, res["alerts"])
        for alert_dict, aid in zip(res["alerts"], ids):
            alert_dict["id"] = aid
        conn.commit()
    finally:
        conn.close()

    alert_by_row = {a["row_number"]: a for a in res["alerts"]}
    priority_counts = {"High": 0, "Medium": 0, "Low": 0}
    for a in res["alerts"]:
        if a["priority"] in priority_counts:
            priority_counts[a["priority"]] += 1

    preview_rows = []
    for p in predictions[:200]:
        al = alert_by_row.get(p["row_number"])
        preview_rows.append(
            {
                "row": p["row_number"],
                "predicted": p["label"],
                "confidence": p["confidence"],
                "priority": al["priority"] if al else "Normal",
                "alert_id": al["id"] if al else None,
                "top_features": p["top_features"],
                "explainer": p["explainer"],
                "protocol": p["protocol"],
                "service": p["service"],
            }
        )

    return jsonify(
        {
            "upload_id": upload_id,
            "filename": f.filename,
            "task": task_scope,
            "model": requested_model_id or det.active_model_id(),
            "totalRows": len(predictions),
            "allowed_count": res["allowed_count"],
            "attacksFound": len(ids),
            "alerts_created": len(ids),
            "processingTimeMs": elapsed_ms,
            "classCounts": class_counts,
            "priorityCounts": priority_counts,
            "detector_status": det.status(),
            "alerts": res["alerts"],
            "rows": preview_rows,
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
        now = time.time()
        cutoff = now - 90.0
        result = []
        for r in rows:
            d = db.row_to_user_dict(r)
            online = conn.execute(
                "SELECT 1 FROM sessions WHERE user_id = ? AND active = 1 AND COALESCE(status, 'ACTIVE') = 'ACTIVE' AND last_active_at >= ? LIMIT 1",
                (r["id"], cutoff),
            ).fetchone() is not None
            d["online"] = online
            d["presence"] = "ONLINE" if online else "OFFLINE"
            d["incidentsAssigned"] = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE assigned_analyst_id = ?", (r["id"],)
            ).fetchone()[0]
            d["tasksAssigned"] = conn.execute(
                "SELECT COUNT(*) FROM incident_tasks WHERE assignee_id = ?", (r["id"],)
            ).fetchone()[0]
            result.append(d)
        return jsonify(result), 200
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
                nids_security.hash_password(password),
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
    action_f = (request.args.get("action") or "").strip()
    user_f = (request.args.get("user") or "").strip().lower()
    date_from = (request.args.get("from") or "").strip()
    date_to = (request.args.get("to") or "").strip()

    where = ["1=1"]
    params = []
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

    conn = db.get_connection()
    try:
        rows = conn.execute(
            f"SELECT * FROM audit_logs WHERE {' AND '.join(where)} ORDER BY COALESCE(seq, 0) DESC, timestamp DESC LIMIT 200",
            params,
        ).fetchall()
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
        replay_speed = db.get_setting(conn, "replay_speed", "20")
    finally:
        conn.close()
    return jsonify(
        {
            "medium_threshold": med,
            "high_threshold": high,
            "mediumThreshold": med,
            "highThreshold": high,
            "monitor_interface": iface,
            "replay_speed": float(replay_speed or 20),
            "replaySpeed": float(replay_speed or 20),
        }
    )


@system_bp.put("/settings")
@auth.require_admin
def save_settings():
    patch = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        cur_med, cur_high = db.get_thresholds(conn)
        med, high = priority.validate_thresholds(
            patch.get("medium_threshold", patch.get("mediumThreshold", cur_med)),
            patch.get("high_threshold", patch.get("highThreshold", cur_high)),
        )
        db.set_setting(conn, "medium_threshold", med)
        db.set_setting(conn, "high_threshold", high)
        replay_speed = patch.get("replaySpeed", patch.get("replay_speed"))
        if replay_speed is not None:
            try:
                speed = max(1.0, min(150.0, float(replay_speed)))
            except (TypeError, ValueError):
                return jsonify({"error": "replaySpeed must be a number between 1 and 150."}), 400
            db.set_setting(conn, "replay_speed", speed)
        conn.commit()
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    finally:
        conn.close()
    return jsonify(
        {
            "medium_threshold": med,
            "high_threshold": high,
            "mediumThreshold": med,
            "highThreshold": high,
            "replaySpeed": float(replay_speed) if replay_speed is not None else None,
        }
    )
