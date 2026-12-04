"""Live monitoring, settings, coverage, SSE stream, and safe demo scenario routes."""

import copy
import json
import queue
from flask import Blueprint, Response, g, jsonify, request, stream_with_context

import auth
import config
import db
from monitor_service import monitor_service

monitor_bp = Blueprint("monitor", __name__, url_prefix="/api/v1")


@monitor_bp.get("/monitor/interfaces")
@auth.require_auth
def get_interfaces():
    return jsonify(monitor_service.list_interfaces())


@monitor_bp.post("/monitor/start")
@auth.require_admin
def start_monitoring():
    data = request.get_json(silent=True) or {}
    ok_flag, payload = monitor_service.start(
        interface=data.get("interface"),
        mode=data.get("mode"),
        pcap=data.get("pcap"),
    )
    if not ok_flag:
        return jsonify({"error": str(payload)}), 400

    conn = db.get_connection()
    try:
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MONITOR_START",
            payload.get("interface", "eth0"),
            f"Started monitoring in {payload.get('mode')} mode",
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify(payload)


@monitor_bp.post("/monitor/stop")
@auth.require_admin
def stop_monitoring():
    _, payload = monitor_service.stop()
    conn = db.get_connection()
    try:
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "MONITOR_STOP",
            payload.get("interface", "eth0"),
            "Stopped live monitoring",
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify(payload)


@monitor_bp.get("/monitor/status")
@auth.require_auth
def get_status():
    return jsonify(monitor_service.get_status())


@monitor_bp.get("/monitor/flows")
@auth.require_auth
def get_flows():
    limit = request.args.get("limit", 100)
    try:
        lim = int(limit)
    except ValueError:
        lim = 100
    return jsonify(monitor_service.get_flows(lim))


@monitor_bp.get("/monitor/coverage")
@auth.require_auth
def get_coverage():
    return jsonify(monitor_service.get_coverage())


@monitor_bp.get("/monitor/stream")
@auth.require_auth
def monitor_stream():
    q = monitor_service.subscribe()

    def generate():
        try:
            init_status = monitor_service.get_status()
            yield f"event: status\ndata: {json.dumps(init_status)}\n\n"
            init_flows = monitor_service.get_flows(50)
            if init_flows:
                yield f"event: flows\ndata: {json.dumps(init_flows)}\n\n"

            while True:
                try:
                    event_name, payload = q.get(timeout=5.0)
                    yield f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
                except queue.Empty:
                    hb = {"timestamp": db.utc_now_iso(), "state": monitor_service.get_status()["state"]}
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
        finally:
            monitor_service.unsubscribe(q)

    headers = {
        "Cache-Control": "no-cache",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }
    return Response(stream_with_context(generate()), mimetype="text/event-stream", headers=headers)


@monitor_bp.get("/monitor/settings")
@auth.require_admin
def get_monitor_settings():
    conn = db.get_connection()
    try:
        settings = db.get_kv(conn, "monitor_settings", copy.deepcopy(config.DEFAULT_MONITOR_SETTINGS))
        hosts_rows = conn.execute("SELECT * FROM known_hosts ORDER BY is_monitor DESC, label ASC").fetchall()
        settings["known_hosts"] = [
            {
                "id": r["id"],
                "label": r["label"],
                "ip": r["ip"],
                "role": r["role"],
                "allowed_ports": r["allowed_ports"],
                "is_monitor": bool(r["is_monitor"]),
            }
            for r in hosts_rows
        ]
        return jsonify(settings)
    finally:
        conn.close()


@monitor_bp.put("/monitor/settings")
@auth.require_admin
def save_monitor_settings():
    patch = request.get_json(silent=True) or {}
    status = monitor_service.get_status()
    if status["state"] in ("monitoring", "starting") and not patch.get("applies_immediately"):
        return jsonify({"error": "Stop monitoring before changing capture interface, mode, or thresholds."}), 409

    conn = db.get_connection()
    try:
        current = db.get_kv(conn, "monitor_settings", copy.deepcopy(config.DEFAULT_MONITOR_SETTINGS))
        if "thresholds" in patch and isinstance(patch["thresholds"], dict):
            th = dict(current.get("thresholds", {}))
            for k, val in patch["thresholds"].items():
                try:
                    num = float(val)
                except (TypeError, ValueError):
                    return jsonify({"error": f"Threshold '{k}' must be a valid number."}), 400
                if num < 1 and k != "incomplete_ratio":
                    return jsonify({"error": f"Threshold '{k}' must be at least 1."}), 400
                if k == "incomplete_ratio" and (num <= 0 or num > 100):
                    return jsonify({"error": "Incomplete-connection ratio must be between 1 and 100 (or 0.01–1.0)."}), 400
                th[k] = num
            current["thresholds"] = th

        for field in ("interface", "interface_ip", "mode", "pcap_file", "placement"):
            if field in patch:
                current[field] = patch[field]

        if "retention" in patch and isinstance(patch["retention"], dict):
            ret = dict(current.get("retention", {}))
            for rk in ("flow_days", "alert_days"):
                if rk in patch["retention"]:
                    try:
                        rv = int(patch["retention"][rk])
                    except (TypeError, ValueError):
                        return jsonify({"error": f"Retention '{rk}' must be a whole number."}), 400
                    if rv < 1:
                        return jsonify({"error": f"Retention '{rk}' must be at least 1 day."}), 400
                    ret[rk] = rv
            current["retention"] = ret

        if "known_hosts" in patch and isinstance(patch["known_hosts"], list):
            conn.execute("DELETE FROM known_hosts")
            for idx, h in enumerate(patch["known_hosts"]):
                role = str(h.get("role", "Other"))
                is_mon = 1 if (h.get("is_monitor") or role.lower() == "monitor") else 0
                conn.execute(
                    "INSERT INTO known_hosts (id, label, ip, role, allowed_ports, is_monitor) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        h.get("id") or f"HOST-{idx + 1:02d}",
                        str(h.get("label", "Host")).strip() or "Host",
                        str(h.get("ip", "")).strip(),
                        role,
                        str(h.get("allowed_ports", "")),
                        is_mon,
                    ),
                )

        db.set_kv(conn, "monitor_settings", current)
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "MONITOR_SETTINGS_UPDATE", "monitor_settings", "Updated live monitoring settings")
        conn.commit()
    finally:
        conn.close()

    return get_monitor_settings()


@monitor_bp.post("/monitor/baseline")
@auth.require_admin
def manage_baseline():
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "start")).lower()
    if action == "reset":
        settings = monitor_service.reset_baseline()
        msg = "Reset baseline statistics"
    else:
        minutes = int(data.get("minutes", 5) or 5)
        if minutes < 1:
            return jsonify({"error": "Learning duration must be at least 1 minute."}), 400
        settings = monitor_service.start_baseline(minutes)
        msg = f"Started baseline learning ({minutes} min)"

    conn = db.get_connection()
    try:
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "BASELINE_UPDATE", "baseline", msg)
        conn.commit()
    finally:
        conn.close()
    return jsonify(settings)


@monitor_bp.post("/demo/scenarios/<scenario_id>/run")
@auth.require_admin
def run_demo(scenario_id: str):
    ok_flag, payload = monitor_service.run_demo_scenario(scenario_id)
    if not ok_flag:
        return jsonify(payload), 400
    conn = db.get_connection()
    try:
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "DEMO_SCENARIO_RUN", f"Scenario {scenario_id}", payload.get("name", ""))
        conn.commit()
    finally:
        conn.close()
    return jsonify(payload)


@monitor_bp.post("/demo/reset")
@auth.require_admin
def reset_demo():
    result = monitor_service.reset_demo_data()
    conn = db.get_connection()
    try:
        db.add_audit_log(conn, g.current_user["name"], g.current_user["role"], "DEMO_RESET", "demo", "Cleared simulated demo alerts and gaps")
        conn.commit()
    finally:
        conn.close()
    return jsonify(result)
