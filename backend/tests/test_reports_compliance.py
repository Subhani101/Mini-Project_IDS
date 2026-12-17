"""Integration tests for Alert -> Case Report -> Automatic Report -> Compliance workflow."""

import os
import sys
import tempfile
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-reports-compliance-32b")

import config  # noqa: E402
import db  # noqa: E402
from app import create_app  # noqa: E402
from routes import alerts_routes  # noqa: E402


@pytest.fixture()
def client_env(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        monkeypatch.setattr(config, "DATA_DIR", tmp_path)
        monkeypatch.setattr(config, "DB_PATH", tmp_path / "nids_test.db")
        monkeypatch.delenv("NIDS_SKIP_DEFAULT_USERS", raising=False)
        app = create_app()
        app.config["TESTING"] = True
        with app.test_client() as client:
            yield client


def _login(client, email, password):
    r1 = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r1.status_code == 200, r1.get_json()
    d1 = r1.get_json()
    conn = db.get_connection()
    try:
        secret = db.get_user_by_email(conn, email)["mfa_secret"]
    finally:
        conn.close()
    code = pyotp.TOTP(secret).now()
    r2 = client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": d1["otpSessionToken"], "otp": code})
    assert r2.status_code == 200, r2.get_json()
    return {"Authorization": f"Bearer {r2.get_json()['token']}"}


def _create_alert(client, admin_h, attack_type="DoS", src="10.0.0.12", dst="192.168.1.50"):
    r = client.post(
        "/api/v1/alerts",
        headers=admin_h,
        json={"attack_type": attack_type, "confidence": 0.93, "source_ip": src, "dest_ip": dst},
    )
    assert r.status_code == 201
    return r.get_json()["id"]


def test_end_to_end_alert_to_report_and_compliance(client_env, monkeypatch):
    client = client_env
    admin_h = _login(client, "admin@campus.edu", "admin2026")
    analyst_h = _login(client, "analyst01@campus.edu", "nids2026")

    # 7. Unresolved alert never appears in Reports
    a_unres = _create_alert(client, admin_h, attack_type="Probe", src="10.0.0.99")
    empty_auto = client.get("/api/v1/reports?reportKind=automatic&page=1&perPage=20", headers=admin_h)
    assert empty_auto.status_code == 200
    assert empty_auto.get_json()["total"] == 0

    # 1 & 2. Real alert -> assign -> investigate -> resolve -> automatic report + pending_review compliance record
    a1 = _create_alert(client, admin_h)
    assert client.post(f"/api/v1/alerts/{a1}/assign", headers=admin_h, json={"analyst_id": "usr-002", "priority": "High"}).status_code == 201
    assert client.patch(f"/api/v1/alerts/{a1}/status", headers=analyst_h, json={"status": "Acknowledged"}).status_code == 200
    assert client.patch(f"/api/v1/alerts/{a1}/status", headers=analyst_h, json={"status": "Investigating"}).status_code == 200
    assert client.post(f"/api/v1/alerts/{a1}/notes", headers=analyst_h, json={"note": "Captured SYN flood PCAP"}).status_code == 201

    res_cr = client.post(
        f"/api/v1/alerts/{a1}/case-report",
        headers=analyst_h,
        json={
            "classification": "True Positive",
            "rationale": "Confirmed SYN flood from external IP",
            "reportHtml": "<h3>Findings</h3><p>High SYN packet rate targeting port 80.</p>",
            "requiresEscalation": "Yes",
        },
    )
    assert res_cr.status_code == 201, res_cr.get_json()
    cr_data = res_cr.get_json()
    report_id = cr_data["reportId"]
    comp_id = cr_data["complianceRecordId"]
    case_id = cr_data["id"]
    assert report_id.startswith("RPT-")
    assert comp_id.startswith("CMP-")

    # 3. Bidirectional navigation links (alert <-> report <-> compliance <-> case)
    rel = client.get(f"/api/v1/alerts/{a1}/related", headers=admin_h)
    assert rel.status_code == 200
    rel_j = rel.get_json()
    assert rel_j["alertId"] == a1
    assert rel_j["caseId"] == case_id
    assert rel_j["reportId"] == report_id
    assert rel_j["complianceRecordId"] == comp_id

    rep_det = client.get(f"/api/v1/reports/{report_id}", headers=admin_h).get_json()
    assert rep_det["reportKind"] == "automatic"
    assert rep_det["alertId"] == a1
    assert rep_det["caseId"] == case_id
    assert rep_det["sourceIp"] == "10.0.0.12"
    assert rep_det["destIp"] == "192.168.1.50"
    assert rep_det["assignedAnalystId"] == "usr-002"
    assert rep_det["complianceRecord"]["id"] == comp_id
    assert rep_det["complianceRecord"]["status"] == "pending_review"

    cmp_det = client.get(f"/api/v1/compliance/{comp_id}", headers=admin_h).get_json()
    assert cmp_det["status"] == "pending_review"
    assert cmp_det["alertId"] == a1
    assert cmp_det["reportId"] == report_id

    # PDF export works
    pdf_res = client.get(f"/api/v1/reports/{report_id}/pdf", headers=admin_h)
    assert pdf_res.status_code == 200
    assert pdf_res.data.startswith(b"%PDF-1.4")

    # 5. Retrying resolve is idempotent and creates NO duplicates
    retry = client.post(
        f"/api/v1/cases/{case_id}/resolve",
        headers=analyst_h,
        json={"verdict": "true_positive", "resolution_summary": "Retry"},
    )
    assert retry.status_code == 200
    assert retry.get_json()["idempotent"] is True
    assert retry.get_json()["reportId"] == report_id
    assert retry.get_json()["complianceRecordId"] == comp_id
    assert client.get("/api/v1/reports?reportKind=automatic&page=1&perPage=20", headers=admin_h).get_json()["total"] == 1
    assert client.get("/api/v1/compliance?page=1&perPage=20", headers=admin_h).get_json()["total"] == 1

    # 4 & 8. Admin creates custom draft, edits (creates v2), publishes; Analyst blocked (403)
    assert client.post("/api/v1/reports", headers=analyst_h, json={"reportKind": "custom", "title": "Nope"}).status_code == 403

    draft = client.post(
        "/api/v1/reports",
        headers=admin_h,
        json={
            "reportKind": "custom",
            "title": "Q4 Executive Briefing",
            "category": "Executive",
            "status": "draft",
            "body": {"reportingPeriod": "Q4 2026", "findings": "Initial findings"},
        },
    )
    assert draft.status_code == 201
    custom_id = draft.get_json()["id"]
    assert draft.get_json()["version"] == 1
    assert draft.get_json()["status"] == "draft"

    edited = client.put(
        f"/api/v1/reports/{custom_id}",
        headers=admin_h,
        json={"title": "Q4 Executive Briefing (Revised)", "body": {"reportingPeriod": "Q4 2026", "findings": "Updated findings"}},
    )
    assert edited.status_code == 200
    assert edited.get_json()["version"] == 2

    pub = client.post(f"/api/v1/reports/{custom_id}/publish", headers=admin_h)
    assert pub.status_code == 200
    assert pub.get_json()["status"] == "published"

    vers = client.get(f"/api/v1/reports/{custom_id}/versions", headers=admin_h).get_json()["versions"]
    assert [v["version"] for v in vers] == [2, 1]

    # 8. Compliance status change requires reviewer/admin + reason, and is audit-logged
    assert client.patch(
        f"/api/v1/compliance/{comp_id}/status",
        headers=analyst_h,
        json={"status": "compliant", "reason": "Self-approve"},
    ).status_code == 403

    assert client.patch(
        f"/api/v1/compliance/{comp_id}/status",
        headers=admin_h,
        json={"status": "compliant", "reason": ""},
    ).status_code == 400

    cmp_ok = client.patch(
        f"/api/v1/compliance/{comp_id}/status",
        headers=admin_h,
        json={"status": "compliant", "reason": "Verified evidence and perimeter mitigation"},
    )
    assert cmp_ok.status_code == 200
    assert cmp_ok.get_json()["status"] == "compliant"

    # 6. Forced failure during resolution rolls back the ENTIRE transaction
    a2 = _create_alert(client, admin_h, attack_type="R2L", src="10.0.0.77")
    assert client.post(f"/api/v1/alerts/{a2}/assign", headers=admin_h, json={"analyst_id": "usr-002", "priority": "High"}).status_code == 201
    assert client.patch(f"/api/v1/alerts/{a2}/status", headers=analyst_h, json={"status": "Investigating"}).status_code == 200

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated DB failure in compliance insert")

    monkeypatch.setattr(alerts_routes, "_create_compliance_record_tx", _boom)
    fail_res = client.post(
        f"/api/v1/alerts/{a2}/case-report",
        headers=analyst_h,
        json={
            "classification": "True Positive",
            "rationale": "Should roll back",
            "reportHtml": "<p>Detailed investigation notes for rollback test.</p>",
            "requiresEscalation": "No",
        },
    )
    assert fail_res.status_code == 500

    # Verify rollback: alert a2 is still Investigating, no case_report/report/compliance created for a2
    a2_state = client.get(f"/api/v1/alerts/{a2}", headers=admin_h).get_json()
    assert a2_state["status"] == "Investigating"
    assert a2_state["case_report_id"] is None
    assert a2_state["report_id"] is None
    assert a2_state["compliance_record_id"] is None
