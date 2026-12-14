"""Sensor fleet, capture controls, mitigation rules, and safe demo scenario routes."""

import secrets
from typing import Any, Dict, List, Optional

from flask import Blueprint, g, jsonify, request

import auth
import db
import priority
from monitor_service import monitor_service

operations_bp = Blueprint("operations", __name__, url_prefix="/api/v1")


def _client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _rule_dict(row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "pattern": row["pattern"],
        "action": row["action"],
        "status": row["status"],
        "createdBy": row["created_by"],
        "createdAt": row["created_at"],
    }


def _sensor_dict(index: int, iface: Dict[str, Any], status: Dict[str, Any]) -> Dict[str, Any]:
    up = bool(iface.get("is_up"))
    is_selected = iface.get("name") == status.get("interface")
    active = is_selected and status.get("state") in ("running", "starting", "no_detector_loaded")
    return {
        "id": f"SEN-{index:02d}",
        "name": iface.get("friendly_name") or iface.get("name"),
        "interface": iface.get("name"),
        "ip": iface.get("IPv4") or iface.get("ip") or "",
        "mac": iface.get("MAC") or "",
        "description": iface.get("description") or "",
        "status": "Online" if up else "Offline",
        "state": "Capturing" if active else ("Up" if up else "Down"),
        "mode": "Live capture" if active else ("Available" if up else "Unavailable"),
        "isWifi": bool(iface.get("is_wifi")),
        "packets": int(status.get("packets", 0)) if is_selected else 0,
        "flows": int(status.get("flows", 0)) if is_selected else 0,
        "alerts": int(status.get("alerts", 0)) if is_selected else 0,
    }


def _current_sensors() -> List[Dict[str, Any]]:
    status = monitor_service.get_status()
    interfaces = monitor_service.list_interfaces()
    sensors = [_sensor_dict(i, iface, status) for i, iface in enumerate(interfaces, start=1)]
    if not sensors:
        sensors.append(
            {
                "id": "SEN-01",
                "name": status.get("interface") or "No capture interface detected",
                "interface": status.get("interface") or "",
                "ip": status.get("interface_ip") or "",
                "mac": "",
                "description": "No live network interfaces were detected by the backend.",
                "status": "Offline",
                "state": status.get("state", "stopped"),
                "mode": "Unavailable",
                "isWifi": False,
                "packets": int(status.get("packets", 0)),
                "flows": int(status.get("flows", 0)),
                "alerts": int(status.get("alerts", 0)),
            }
        )
    return sensors


@operations_bp.get("/sensors")
@auth.require_auth
def list_sensors():
    return jsonify(_current_sensors()), 200


def _resolve_sensor_interface(sensor_id: Optional[str]) -> Optional[str]:
    if not sensor_id:
        return None
    try:
        index = int(str(sensor_id).upper().replace("SEN-", "")) - 1
    except ValueError:
        return None
    interfaces = monitor_service.list_interfaces()
    if 0 <= index < len(interfaces):
        return interfaces[index].get("name")
    return None


@operations_bp.post("/capture/start")
@auth.require_admin
def start_capture():
    payload = request.get_json(silent=True) or {}
    sensor_id = str(payload.get("sensorId") or "").strip()
    interface = str(payload.get("interface") or "").strip() or _resolve_sensor_interface(sensor_id)
    ok_flag, result = monitor_service.start(interface=interface or None)
    if not ok_flag:
        return jsonify({"error": str(result), "running": False, "sensorId": sensor_id}), 400
    conn = db.get_connection()
    try:
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "CAPTURE_START",
            sensor_id or interface or "auto",
            f"Started live capture on {result.get('interface', interface or 'auto')}",
            "Medium",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="sensor",
            entity_id=sensor_id or interface or "auto",
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"running": True, "sensorId": sensor_id, "sensor": _current_sensors(), "status": result}), 200


@operations_bp.post("/capture/stop")
@auth.require_admin
def stop_capture():
    payload = request.get_json(silent=True) or {}
    sensor_id = str(payload.get("sensorId") or "").strip()
    _, result = monitor_service.stop()
    conn = db.get_connection()
    try:
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "CAPTURE_STOP",
            sensor_id or "auto",
            "Stopped live packet capture",
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="sensor",
            entity_id=sensor_id or "auto",
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"running": False, "sensorId": sensor_id, "sensor": _current_sensors(), "status": result}), 200


# ── Mitigation rules ────────────────────────────────────────────────────────
@operations_bp.get("/rules")
@auth.require_auth
def list_rules():
    conn = db.get_connection()
    try:
        rows = conn.execute("SELECT * FROM mitigation_rules ORDER BY created_at DESC").fetchall()
        return jsonify([_rule_dict(r) for r in rows]), 200
    finally:
        conn.close()


@operations_bp.post("/rules")
@auth.require_admin
def create_rule():
    payload = request.get_json(silent=True) or {}
    name = str(payload.get("name") or "").strip()
    pattern = str(payload.get("pattern") or "").strip()
    action = str(payload.get("action") or "BLOCK").strip().upper()
    if not name or not pattern:
        return jsonify({"error": "name and pattern are required."}), 400
    if action not in ("BLOCK", "ALERT", "ALLOW", "MONITOR"):
        return jsonify({"error": "action must be one of BLOCK, ALERT, ALLOW, MONITOR."}), 400

    rid = f"RULE-{secrets.token_hex(3).upper()}"
    now_iso = db.utc_now_iso()
    conn = db.get_connection()
    try:
        conn.execute(
            "INSERT INTO mitigation_rules (id, name, pattern, action, status, created_by, created_at) "
            "VALUES (?, ?, ?, ?, 'Active', ?, ?)",
            (rid, name[:160], pattern[:240], action, g.current_user["name"], now_iso),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "RULE_CREATE",
            rid,
            f"Created mitigation rule '{name}' ({action})",
            "Medium",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="rule",
            entity_id=rid,
        )
        conn.commit()
        row = conn.execute("SELECT * FROM mitigation_rules WHERE id = ?", (rid,)).fetchone()
        return jsonify(_rule_dict(row)), 201
    finally:
        conn.close()


@operations_bp.patch("/rules/<rule_id>")
@auth.require_admin
def update_rule(rule_id: str):
    payload = request.get_json(silent=True) or {}
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM mitigation_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return jsonify({"error": "Rule not found."}), 404
        name = str(payload.get("name", row["name"]))[:160]
        pattern = str(payload.get("pattern", row["pattern"]))[:240]
        action = str(payload.get("action", row["action"])).upper()
        status = str(payload.get("status", row["status"]))[:32]
        if action not in ("BLOCK", "ALERT", "ALLOW", "MONITOR"):
            return jsonify({"error": "action must be one of BLOCK, ALERT, ALLOW, MONITOR."}), 400
        conn.execute(
            "UPDATE mitigation_rules SET name = ?, pattern = ?, action = ?, status = ? WHERE id = ?",
            (name, pattern, action, status, rule_id),
        )
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "RULE_UPDATE",
            rule_id,
            f"Updated mitigation rule '{name}'",
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="rule",
            entity_id=rule_id,
        )
        conn.commit()
        row = conn.execute("SELECT * FROM mitigation_rules WHERE id = ?", (rule_id,)).fetchone()
        return jsonify(_rule_dict(row)), 200
    finally:
        conn.close()


@operations_bp.delete("/rules/<rule_id>")
@auth.require_admin
def delete_rule(rule_id: str):
    conn = db.get_connection()
    try:
        row = conn.execute("SELECT * FROM mitigation_rules WHERE id = ?", (rule_id,)).fetchone()
        if not row:
            return jsonify({"error": "Rule not found."}), 404
        conn.execute("DELETE FROM mitigation_rules WHERE id = ?", (rule_id,))
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "RULE_DELETE",
            rule_id,
            f"Deleted mitigation rule '{row['name']}'",
            "Medium",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="rule",
            entity_id=rule_id,
        )
        conn.commit()
        return jsonify({"deleted": rule_id}), 200
    finally:
        conn.close()


# ── Safe demo scenarios ─────────────────────────────────────────────────────
def _create_demo_alert(
    conn,
    attack_type: str,
    confidence: float,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    protocol: str,
    note: str,
) -> Optional[Dict[str, Any]]:
    med, high = db.get_thresholds(conn)
    ev = priority.evaluate_prediction({"attack_type": attack_type, "confidence": confidence}, med, high)
    if ev["decision"] == "ALLOW":
        return None
    ids = db.insert_alerts(
        conn,
        [
            {
                "upload_id": "DEMO",
                "row_number": 0,
                "attack_type": ev["attack_type"],
                "confidence": ev["confidence"],
                "severity_weight": ev["severity_weight"],
                "priority_score": ev["priority_score"],
                "priority": ev["priority"],
                "status": "Unreviewed",
                "needs_review": True,
                "top_features": [],
                "source_ip": src_ip,
                "dest_ip": dst_ip,
                "src_port": sport,
                "dst_port": dport,
                "protocol": protocol,
            }
        ],
    )
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (ids[0],)).fetchone()
    return {"alert": db.row_to_alert_dict(row), "note": note}


@operations_bp.post("/demo/scenarios/<scenario_id>/run")
@auth.require_admin
def run_demo_scenario(scenario_id: str):
    sid = str(scenario_id).strip()
    conn = db.get_connection()
    try:
        result: Dict[str, Any]
        if sid == "1":
            result = {
                "alert_id": None,
                "priority": "None",
                "explanation": "Normal HTTP browsing from 192.168.1.30 to 192.168.1.20 completed cleanly. No alert was generated.",
            }
        elif sid == "2":
            created = _create_demo_alert(
                conn,
                "Probe",
                0.94,
                "192.168.1.10",
                "192.168.1.20",
                53124,
                80,
                "TCP",
                "Rule-based probe pattern: 42 connections in 10 s with 38 incomplete handshakes.",
            )
            alert = created["alert"] if created else None
            result = {
                "alert_id": alert["id"] if alert else None,
                "priority": alert["priority"] if alert else "None",
                "explanation": created["note"] if created else "No alert generated.",
            }
        elif sid == "3":
            result = {
                "alert_id": None,
                "priority": "None",
                "explanation": "All 28 TCP requests completed cleanly (SYN -> SYN/ACK -> ACK -> FIN). Treated as legitimate heavy traffic.",
            }
        elif sid == "4":
            demo_events = [
                ("Probe", 0.40, "192.168.1.31", "192.168.1.20", 40001, 80),
                ("DoS", 0.72, "192.168.1.32", "192.168.1.20", 40002, 443),
                ("U2R", 0.91, "192.168.1.33", "192.168.1.20", 40003, 22),
            ]
            levels: List[str] = []
            ids: List[int] = []
            for attack, conf, src, dst, sport, dport in demo_events:
                created = _create_demo_alert(
                    conn, attack, conf, src, dst, sport, dport, "TCP", "Priority demonstration event."
                )
                if created:
                    levels.append(created["alert"]["priority"])
                    ids.append(created["alert"]["id"])
            result = {
                "alert_id": ids[-1] if ids else None,
                "priority": levels[-1] if levels else "None",
                "priorities": levels,
                "alert_ids": ids,
                "explanation": "Distinct Low, Medium, and High priority alerts were created from simulated evidence strength.",
            }
        elif sid == "5":
            result = {
                "alert_id": None,
                "priority": "None",
                "explanation": "Traffic between two hosts on an unmirrored switch port is not visible to this monitor. Coverage records 'traffic not visible' without inventing a source IP.",
            }
        else:
            return jsonify({"error": f"Unknown demo scenario '{sid}'."}), 404

        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "DEMO_SCENARIO_RUN",
            f"scenario-{sid}",
            result.get("explanation", ""),
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="demo",
            entity_id=sid,
        )
        conn.commit()
        return jsonify(result), 200
    finally:
        conn.close()


@operations_bp.post("/demo/reset")
@auth.require_admin
def reset_demo_data():
    conn = db.get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM alerts WHERE upload_id = 'DEMO'").fetchone()[0]
        conn.execute("DELETE FROM alerts WHERE upload_id = 'DEMO'")
        db.add_audit_log(
            conn,
            g.current_user["name"],
            g.current_user["role"],
            "DEMO_DATA_RESET",
            "demo",
            f"Removed {count} simulated demo alert(s)",
            "Low",
            _client_ip(),
            user_id=g.current_user["id"],
            entity_type="demo",
            entity_id="reset",
        )
        conn.commit()
        return jsonify({"cleared": count, "message": f"Removed {count} demo alert(s)."}), 200
    finally:
        conn.close()
