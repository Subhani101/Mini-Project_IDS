"""Integration tests for Alert assignment, case reports, closure, escalation, and audit logs."""

import os
import sys
import tempfile
from pathlib import Path
import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-api-tests-32bytes")

import config  # noqa: E402
import db  # noqa: E402
import detector  # noqa: E402
from app import create_app  # noqa: E402
from monitor_service import monitor_service  # noqa: E402


@pytest.fixture()
def client_env(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_nids.db")
        monkeypatch.setattr(config, "SECRET_KEY", "test-secret-key-for-api-tests-32bytes")
        orig_models_dir = detector.MODELS_DIR
        models_dir = tmp_path / "models"
        models_dir.mkdir()
        detector.MODELS_DIR = models_dir
        monitor_service._detector = detector.Detector(models_dir=models_dir)

        app = create_app()
        yield app.test_client()

        detector.MODELS_DIR = orig_models_dir
        monitor_service._detector = detector.Detector(models_dir=orig_models_dir)


def _login(client, email, password):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    tmp_tok = r.get_json()["otpSessionToken"]
    conn = db.get_connection()
    try:
        secret = db.get_user_by_email(conn, email)["mfa_secret"]
    finally:
        conn.close()
    o = client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": tmp_tok, "otp": pyotp.TOTP(secret).now()})
    assert o.status_code == 200
    return o.get_json()["token"]


def _seed_two_alerts():
    conn = db.get_connection()
    try:
        ids = db.insert_alerts(
            conn,
            [
                {
                    "upload_id": "TEST-1",
                    "row_number": 1,
                    "attack_type": "DoS",
                    "confidence": 0.91,
                    "severity_weight": 0.7,
                    "priority_score": 0.637,
                    "priority": "High",
                    "status": "Unreviewed",
                    "needs_review": True,
                    "top_features": [{"feature": "serror_rate", "value": 0.95, "contribution": 0.5}],
                    "source_ip": "10.0.0.50",
                    "dest_ip": "192.168.1.20",
                    "src_port": 44120,
                    "dst_port": 80,
                    "protocol": "TCP",
                },
                {
                    "upload_id": "TEST-1",
                    "row_number": 2,
                    "attack_type": "Probe",
                    "confidence": 0.65,
                    "severity_weight": 0.4,
                    "priority_score": 0.26,
                    "priority": "Low",
                    "status": "Unreviewed",
                    "needs_review": True,
                    "top_features": [],
                    "source_ip": "10.0.0.51",
                    "dest_ip": "192.168.1.21",
                    "src_port": 51000,
                    "dst_port": 22,
                    "protocol": "TCP",
                },
            ],
        )
        conn.commit()
        return ids
    finally:
        conn.close()


def test_assign_and_case_report_workflow(client_env):
    client = client_env
    alert_ids = _seed_two_alerts()
    a1, a2 = alert_ids[0], alert_ids[1]

    # Auth required
    assert client.post(f"/api/v1/alerts/{a1}/assign").status_code == 401
    assert client.get("/api/v1/case-reports").status_code == 401

    admin_tok = _login(client, "admin@campus.edu", "admin2026")
    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    tok = _login(client, "analyst01@campus.edu", "nids2026")
    headers = {"Authorization": f"Bearer {tok}"}

    # Admin assigns alert 1 and alert 2 to Analyst 01 (usr-002)
    res_assign = client.post(
        f"/api/v1/alerts/{a1}/assign",
        headers=admin_headers,
        json={"analyst_id": "usr-002", "priority": "High"},
    )
    assert res_assign.status_code == 201
    assigned = res_assign.get_json()
    assert assigned["analyst_id"] == "usr-002"
    assert assigned["assigned_to_name"] == "Analyst 01"
    assert assigned["source_ip"] == "10.0.0.50"
    assert assigned["attack_type"] == "DoS"

    res_assign2 = client.post(
        f"/api/v1/alerts/{a2}/assign",
        headers=admin_headers,
        json={"analyst_id": "usr-002", "priority": "Medium"},
    )
    assert res_assign2.status_code == 201

    # Analyst sees both in my-assignments and status=Assigned
    q_me = client.get("/api/v1/alerts/my-assignments", headers=headers).get_json()
    assert q_me["total"] == 2

    q_st = client.get("/api/v1/alerts?status=Assigned", headers=headers).get_json()
    assert q_st["total"] == 2

    # Validation failures on case report
    bad1 = client.post(
        f"/api/v1/alerts/{a1}/case-report",
        headers=headers,
        json={"classification": "Invalid", "reportHtml": "<p>Valid content here</p>", "requiresEscalation": "No"},
    )
    assert bad1.status_code == 400

    bad2 = client.post(
        f"/api/v1/alerts/{a1}/case-report",
        headers=headers,
        json={"classification": "True Positive", "reportHtml": "<p>short</p>", "requiresEscalation": "Yes"},
    )
    assert bad2.status_code == 400

    # Submit True Positive with escalation = Yes
    tp_res = client.post(
        f"/api/v1/alerts/{a1}/case-report",
        headers=headers,
        json={
            "classification": "True Positive",
            "rationale": "Confirmed SYN flood from external host.",
            "reportHtml": "<h3>1. Time of Activity</h3><p>2026-12-15 10:00 UTC</p><h3>3. Reason for Classifying as True Positive</h3><p>High serror_rate on port 80.</p>",
            "requiresEscalation": "Yes",
        },
    )
    assert tp_res.status_code == 201
    tp_data = tp_res.get_json()
    assert tp_data["classification"] == "True Positive"
    assert tp_data["requiresEscalation"] == "Yes"
    assert tp_data["incidentId"] is not None
    assert tp_data["incidentCode"].startswith("INC-")
    assert tp_data["alert"]["status"] == "Resolved"
    assert tp_data["alert"]["assignment_closed_at"] is not None
    assert tp_data["alert"]["source_ip"] == "10.0.0.50"

    # Submit False Positive with escalation = No (must NOT create incident)
    conn = db.get_connection()
    try:
        inc_before = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    finally:
        conn.close()

    fp_res = client.post(
        f"/api/v1/alerts/{a2}/case-report",
        headers=headers,
        json={
            "classification": "False Positive",
            "rationale": "Authorized internal vulnerability scanner.",
            "reportHtml": "<h3>1. Time of Activity</h3><p>2026-12-15 10:05 UTC</p><h3>3. Reason for Classifying as False Positive</h3><p>Known scanner IP.</p>",
            "requiresEscalation": "No",
        },
    )
    assert fp_res.status_code == 201
    fp_data = fp_res.get_json()
    assert fp_data["classification"] == "False Positive"
    assert fp_data["requiresEscalation"] == "No"
    assert fp_data["incidentId"] is None
    assert fp_data["alert"]["status"] == "Resolved"

    conn = db.get_connection()
    try:
        inc_after = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        assert inc_after == inc_before
        audit_actions = [
            r["action"]
            for r in conn.execute("SELECT action FROM audit_logs ORDER BY seq ASC").fetchall()
        ]
        assert "ALERT_ASSIGNED" in audit_actions
        assert "INCIDENT_CREATED" in audit_actions
        assert "CASE_REPORT_SUBMITTED" in audit_actions
    finally:
        conn.close()

    # List & fetch case reports
    list_res = client.get("/api/v1/case-reports", headers=headers)
    assert list_res.status_code == 200
    assert list_res.get_json()["total"] == 2

    one_res = client.get(f"/api/v1/case-reports/{tp_data['id']}", headers=headers)
    assert one_res.status_code == 200
    assert one_res.get_json()["alert"]["id"] == a1

    # Admin sees all case reports and can reassign a Resolved alert if unhappy with the report
    admin_reports = client.get("/api/v1/case-reports", headers=admin_headers)
    assert admin_reports.status_code == 200
    assert admin_reports.get_json()["total"] == 2

    admin_alerts = client.get("/api/v1/alerts?status=Resolved", headers=admin_headers).get_json()["alerts"]
    a2_row = next(x for x in admin_alerts if x["id"] == a2)
    assert a2_row["case_report_id"] == fp_data["id"]

    reopen = client.post(
        f"/api/v1/alerts/{a2}/reassign",
        headers=admin_headers,
        json={"analyst_id": "usr-002", "priority": "High", "instructions": "Re-verify scanner IP"},
    )
    assert reopen.status_code == 200
    assert reopen.get_json()["status"] == "Assigned"
    assert reopen.get_json()["instructions"] == "Re-verify scanner IP"

    hist_a2 = client.get(f"/api/v1/alerts/{a2}/history", headers=admin_headers).get_json()
    assert len(hist_a2["assignments"]) == 2
    assert [h["to_status"] for h in hist_a2["statusHistory"]] == ["Assigned", "Resolved", "Assigned"]
