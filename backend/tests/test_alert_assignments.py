"""Integration tests for alert assignment workflow, analyst scoping, history, and validation."""

import os
import sys
import tempfile
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-alert-assignments-32b")

import config  # noqa: E402
import db  # noqa: E402
import nids_security  # noqa: E402
from app import create_app  # noqa: E402


@pytest.fixture()
def client_env(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        monkeypatch.setattr(config, "DATA_DIR", tmp_path)
        monkeypatch.setattr(config, "DB_PATH", tmp_path / "nids_test.db")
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
        row = conn.execute("SELECT mfa_secret FROM users WHERE email = ?", (email,)).fetchone()
        secret = row["mfa_secret"]
    finally:
        conn.close()
    code = pyotp.TOTP(secret).now()
    r2 = client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": d1["otpSessionToken"], "otp": code})
    assert r2.status_code == 200, r2.get_json()
    return r2.get_json()["token"]


def _create_alert(client, admin_headers, attack_type="DoS", src="10.10.10.5", dst="192.168.1.50"):
    res = client.post(
        "/api/v1/alerts",
        headers=admin_headers,
        json={"attack_type": attack_type, "confidence": 0.91, "source_ip": src, "dest_ip": dst},
    )
    assert res.status_code == 201, res.get_json()
    return res.get_json()["id"]


def test_full_assignment_scoping_history_and_validation(client_env):
    client = client_env
    conn = db.get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO users (id, name, username, email, password_hash, role, job_title, status, mfa_enabled, mfa_confirmed, mfa_secret)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
            """,
            ("usr-003", "Analyst 02", "analyst02", "analyst02@campus.edu", nids_security.hash_password("nids2026"), "Analyst", "SOC Security Analyst", "Active", pyotp.random_base32()),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO users (id, name, username, email, password_hash, role, job_title, status, mfa_enabled, mfa_confirmed, mfa_secret)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?)
            """,
            ("usr-006", "Analyst 05", "analyst05", "analyst05@campus.edu", nids_security.hash_password("nids2026"), "Analyst", "SOC Security Analyst", "Inactive", pyotp.random_base32()),
        )
        conn.commit()
    finally:
        conn.close()

    admin_tok = _login(client, "admin@campus.edu", "admin2026")
    a1_tok = _login(client, "analyst01@campus.edu", "nids2026")
    a2_tok = _login(client, "analyst02@campus.edu", "nids2026")

    admin_h = {"Authorization": f"Bearer {admin_tok}"}
    a1_h = {"Authorization": f"Bearer {a1_tok}"}
    a2_h = {"Authorization": f"Bearer {a2_tok}"}

    # Eligible analysts: only Active Analysts, never Admins or Inactive
    analysts_res = client.get("/api/v1/alerts/analysts", headers=admin_h)
    assert analysts_res.status_code == 200
    analysts = analysts_res.get_json()["analysts"]
    ids = {u["id"] for u in analysts}
    assert "usr-002" in ids
    assert "usr-003" in ids
    assert "usr-001" not in ids  # Admin excluded
    assert "usr-006" not in ids  # Inactive excluded

    alert_id = _create_alert(client, admin_h)
    alert_id_2 = _create_alert(client, admin_h, attack_type="Probe", src="10.10.10.9")

    # 6. Inactive user and admin-as-analyst rejected
    r_inactive = client.post(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=admin_h,
        json={"analyst_id": "usr-006", "priority": "High"},
    )
    assert r_inactive.status_code == 400

    r_admin = client.post(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=admin_h,
        json={"analyst_id": "usr-001", "priority": "High"},
    )
    assert r_admin.status_code == 400

    r_unknown = client.post(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=admin_h,
        json={"analyst_id": "usr-999", "priority": "High"},
    )
    assert r_unknown.status_code == 404

    # 1. Admin assigns Alert X to Analyst A (usr-002); assigned_by comes from token (ignores spoofed field)
    r_assign = client.post(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=admin_h,
        json={
            "analyst_id": "usr-002",
            "assigned_by": "usr-999",
            "priority": "Critical",
            "instructions": "Inspect SYN flood origin",
        },
    )
    assert r_assign.status_code == 201, r_assign.get_json()
    assigned_data = r_assign.get_json()
    assert assigned_data["status"] == "Assigned"
    assert assigned_data["analyst_id"] == "usr-002"
    assert assigned_data["assigned_by"] == "usr-001"
    assert assigned_data["assignment_priority"] == "Critical"

    # 7. Duplicate assignment of the same active alert is rejected
    r_dup = client.post(
        f"/api/v1/alerts/{alert_id}/assign",
        headers=admin_h,
        json={"analyst_id": "usr-003", "priority": "High"},
    )
    assert r_dup.status_code == 409

    # 2. Analyst A sees Alert X; Analyst B does not
    my_a1 = client.get("/api/v1/alerts/my-assignments", headers=a1_h)
    assert my_a1.status_code == 200
    assert [x["id"] for x in my_a1.get_json()["assignments"]] == [alert_id]

    my_a2 = client.get("/api/v1/alerts/my-assignments", headers=a2_h)
    assert my_a2.status_code == 200
    assert my_a2.get_json()["assignments"] == []

    # 3. Analyst B requests Alert X by ID and gets denied (403)
    assert client.get(f"/api/v1/alerts/{alert_id}", headers=a2_h).status_code == 403
    assert client.get(f"/api/v1/alerts/{alert_id}/history", headers=a2_h).status_code == 403
    assert client.patch(f"/api/v1/alerts/{alert_id}/status", headers=a2_h, json={"status": "Acknowledged"}).status_code == 403
    assert client.post(f"/api/v1/alerts/{alert_id}/notes", headers=a2_h, json={"note": "Sneaky"}).status_code == 403

    # Analysts cannot reassign alerts
    assert client.post(f"/api/v1/alerts/{alert_id}/reassign", headers=a1_h, json={"analyst_id": "usr-003"}).status_code == 403

    # 4. Acknowledge -> Investigating -> note -> Resolve; history records each step
    assert client.patch(f"/api/v1/alerts/{alert_id}/status", headers=a1_h, json={"status": "Acknowledged"}).get_json()["status"] == "Acknowledged"
    assert client.patch(f"/api/v1/alerts/{alert_id}/status", headers=a1_h, json={"status": "Investigating"}).get_json()["status"] == "Investigating"

    note_res = client.post(f"/api/v1/alerts/{alert_id}/notes", headers=a1_h, json={"note": "Confirmed spoofed source IP"})
    assert note_res.status_code == 201
    assert note_res.get_json()["author_id"] == "usr-002"

    res_done = client.patch(f"/api/v1/alerts/{alert_id}/status", headers=a1_h, json={"status": "Resolved", "note": "Blocked at perimeter"})
    assert res_done.status_code == 200
    assert res_done.get_json()["status"] == "Resolved"

    hist = client.get(f"/api/v1/alerts/{alert_id}/history", headers=admin_h).get_json()
    assert [h["to_status"] for h in hist["statusHistory"]] == ["Assigned", "Acknowledged", "Investigating", "Resolved"]
    assert len(hist["notes"]) == 2

    # 5. Admin assigns alert_id_2 to Analyst A, then reassigns to Analyst B; history keeps both assignments
    assert client.post(f"/api/v1/alerts/{alert_id_2}/assign", headers=admin_h, json={"analyst_id": "usr-002", "priority": "Medium"}).status_code == 201
    r_reassign = client.post(
        f"/api/v1/alerts/{alert_id_2}/reassign",
        headers=admin_h,
        json={"analyst_id": "usr-003", "priority": "High", "instructions": "Handover to Analyst 02"},
    )
    assert r_reassign.status_code == 200
    assert r_reassign.get_json()["analyst_id"] == "usr-003"

    hist2 = client.get(f"/api/v1/alerts/{alert_id_2}/history", headers=admin_h).get_json()
    assert len(hist2["assignments"]) == 2
    assert hist2["assignments"][0]["analyst_id"] == "usr-002"
    assert hist2["assignments"][0]["assignment_status"] == "Reassigned"
    assert hist2["assignments"][0]["closed_at"] is not None
    assert hist2["assignments"][1]["analyst_id"] == "usr-003"
    assert hist2["assignments"][1]["assignment_status"] == "Assigned"
    assert hist2["assignments"][1]["closed_at"] is None

    # 9. Existing Alerts list, filters, and View still work
    f_res = client.get("/api/v1/alerts?status=Resolved", headers=admin_h)
    assert f_res.status_code == 200
    assert any(a["id"] == alert_id for a in f_res.get_json()["alerts"])

    f_asg = client.get("/api/v1/alerts?status=Assigned", headers=admin_h)
    assert f_asg.status_code == 200
    assert any(a["id"] == alert_id_2 for a in f_asg.get_json()["alerts"])

    all_asg = client.get("/api/v1/alerts/assignments", headers=admin_h)
    assert all_asg.status_code == 200
    assert all_asg.get_json()["summary"]["resolved"] >= 1
