"""Unit, API, and Integration tests for NIDS Incident Management, Auth, RBAC, Data Access, Audit Integrity, and CSV Exports."""

import os
import sqlite3
import sys
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import app as app_module
import config
import db
import nids_security
import seed


@pytest.fixture()
def client_ctx(tmp_path, monkeypatch):
    db_file = tmp_path / "incident_test.db"
    restricted_dir = tmp_path / "restricted"
    restricted_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("NIDS_SECRET_KEY", "a" * 64)
    monkeypatch.setenv("NIDS_DB_PATH", str(db_file))
    monkeypatch.setenv("NIDS_RESTRICTED_DIR", str(restricted_dir))
    monkeypatch.setattr(config, "SECRET_KEY", "a" * 64)
    monkeypatch.setattr(config, "DB_PATH", db_file)

    import routes.data_access_routes as dar_mod
    monkeypatch.setattr(dar_mod, "RESTRICTED_DIR", restricted_dir.resolve())

    flask_app = app_module.create_app()
    flask_app.config["TESTING"] = True
    return flask_app.test_client(), db_file


def _login_user(client, identifier: str, password: str) -> dict:
    r = client.post("/api/v1/auth/login", json={"email": identifier, "password": password})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    conn = db.get_connection()
    try:
        row = db.get_user_by_identifier(conn, identifier)
        secret = row["mfa_secret"]
    finally:
        conn.close()
    v = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": pyotp.TOTP(secret).now()},
    )
    assert v.status_code == 200, v.get_json()
    return v.get_json()


def test_unit_security_password_policy_argon2_and_csv_escape():
    assert nids_security.validate_strong_password("Short1!") is not None
    assert nids_security.validate_strong_password("nouppercase123!") is not None
    assert nids_security.validate_strong_password("NOLOWERCASE123!") is not None
    assert nids_security.validate_strong_password("NoDigitsHere!!") is not None
    assert nids_security.validate_strong_password("NoSymbolHere123") is not None
    assert nids_security.validate_strong_password("analyst1", username="analyst1") is not None
    assert nids_security.validate_strong_password("ValidStrong#2026!", username="analyst1") is None

    h = nids_security.hash_password("ValidStrong#2026!")
    assert h.startswith("$argon2")
    assert nids_security.verify_password(h, "ValidStrong#2026!")
    assert not nids_security.verify_password(h, "WrongPass#2026!")

    assert nids_security.escape_csv_cell("=CMD()") == "'=CMD()"
    assert nids_security.escape_csv_cell("+1+1") == "'+1+1"
    assert nids_security.escape_csv_cell("-1") == "'-1"
    assert nids_security.escape_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert nids_security.escape_csv_cell("normal") == "normal"


def test_audit_triggers_and_hash_chain_verification(client_ctx):
    client, db_file = client_ctx
    admin = _login_user(client, "admin@campus.edu", "admin2026")
    hdrs = {"Authorization": f"Bearer {admin['token']}"}

    # Verify hash chain is valid
    v = client.get("/api/v1/admin/audit-logs/verify", headers=hdrs)
    assert v.status_code == 200
    assert v.get_json()["valid"] is True
    assert v.get_json()["recordsChecked"] >= 1

    # DB triggers reject UPDATE and DELETE on audit_logs
    conn = sqlite3.connect(str(db_file))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE audit_logs SET action = 'TAMPERED'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM audit_logs")
    conn.close()


def test_analyst_management_forced_password_change_and_deactivation(client_ctx):
    client, _ = client_ctx
    admin = _login_user(client, "admin@campus.edu", "admin2026")
    adm_h = {"Authorization": f"Bearer {admin['token']}"}

    # Create analyst
    c = client.post(
        "/api/v1/admin/analysts",
        headers=adm_h,
        json={
            "fullName": "Test Analyst",
            "analystId": "ANL-901",
            "username": "tan901",
            "email": "tan901@campus.edu",
            "password": "StrongPass#2026!",
            "confirmPassword": "StrongPass#2026!",
        },
    )
    assert c.status_code == 201, c.get_json()
    uid = c.get_json()["id"]

    # Duplicate check -> 409
    dup = client.post(
        "/api/v1/admin/analysts",
        headers=adm_h,
        json={
            "fullName": "Dup",
            "analystId": "ANL-901",
            "username": "tan901",
            "email": "tan901@campus.edu",
            "password": "StrongPass#2026!",
        },
    )
    assert dup.status_code == 409
    assert "username" in dup.get_json()["fields"]

    # New analyst logs in -> must_change_password blocks /incidents with 403 PASSWORD_CHANGE_REQUIRED
    anl = _login_user(client, "tan901", "StrongPass#2026!")
    anl_h = {"Authorization": f"Bearer {anl['token']}"}
    blocked = client.get("/api/v1/incidents", headers=anl_h)
    assert blocked.status_code == 403
    assert blocked.get_json()["code"] == "PASSWORD_CHANGE_REQUIRED"

    # Change password unlocks access & heartbeat works
    cp = client.post(
        "/api/v1/auth/change-password",
        headers=anl_h,
        json={"currentPassword": "StrongPass#2026!", "newPassword": "UpdatedPass#2026!"},
    )
    assert cp.status_code == 200
    assert client.post("/api/v1/auth/heartbeat", headers=anl_h).status_code == 200
    assert client.get("/api/v1/incidents", headers=anl_h).status_code == 200

    # Analyst cannot access Admin endpoints
    assert client.get("/api/v1/admin/analysts", headers=anl_h).status_code == 403

    # Deactivation immediately revokes active sessions
    deact = client.patch(f"/api/v1/admin/analysts/{uid}/status", headers=adm_h, json={"status": "INACTIVE"})
    assert deact.status_code == 200
    assert client.get("/api/v1/incidents", headers=anl_h).status_code == 401


def test_incidents_optimistic_locking_responses_and_data_access(client_ctx):
    client, _ = client_ctx
    admin = _login_user(client, "admin@campus.edu", "admin2026")
    adm_h = {"Authorization": f"Bearer {admin['token']}"}
    anl1 = _login_user(client, "analyst01@campus.edu", "nids2026")
    anl1_h = {"Authorization": f"Bearer {anl1['token']}"}

    # Create analyst02 via Admin API
    c2 = client.post(
        "/api/v1/admin/analysts",
        headers=adm_h,
        json={
            "fullName": "Analyst 02",
            "analystId": "ANL-002",
            "username": "analyst02",
            "email": "analyst02@campus.edu",
            "password": "Analyst02#2026!",
            "confirmPassword": "Analyst02#2026!",
        },
    )
    assert c2.status_code == 201
    anl2 = _login_user(client, "analyst02@campus.edu", "Analyst02#2026!")
    anl2_h = {"Authorization": f"Bearer {anl2['token']}"}
    assert client.post(
        "/api/v1/auth/change-password",
        headers=anl2_h,
        json={"currentPassword": "Analyst02#2026!", "newPassword": "Analyst02New#2026!"},
    ).status_code == 200

    # Admin creates & assigns incident to analyst01
    inc = client.post(
        "/api/v1/incidents",
        headers=adm_h,
        json={
            "title": "SYN Flood Investigation",
            "priority": "HIGH",
            "assignedAnalystId": anl1["user"]["id"],
            "dueAt": "2020-01-01T00:00:00Z",
        },
    )
    assert inc.status_code == 201
    inc_data = inc.get_json()
    inc_id = inc_data["id"]

    # Analyst 2 gets 404 (not 403)
    assert client.get(f"/api/v1/incidents/{inc_id}", headers=anl2_h).status_code == 404

    # Analyst 1 updates status with version=1 -> version becomes 2
    st1 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=anl1_h,
        json={"status": "IN_PROGRESS", "version": 1},
    )
    assert st1.status_code == 200
    assert st1.get_json()["version"] == 2

    # Stale version=1 -> 409 Conflict
    stale = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=anl1_h,
        json={"status": "COMPLETED", "version": 1},
    )
    assert stale.status_code == 409

    # Analyst 1 submits response and completes incident
    rsp = client.post(
        f"/api/v1/incidents/{inc_id}/responses",
        headers=anl1_h,
        json={"body": "Blocked offending subnet at perimeter.", "notes": "Verified logs."},
    )
    assert rsp.status_code == 201
    assert client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers=anl1_h,
        json={"status": "COMPLETED", "version": 2},
    ).status_code == 200

    # Analyst cannot reopen (403); Admin can reopen
    assert client.post(f"/api/v1/incidents/{inc_id}/reopen", headers=anl1_h, json={"reason": "test"}).status_code == 403
    assert client.post(f"/api/v1/incidents/{inc_id}/reopen", headers=adm_h, json={"reason": "Follow-up needed", "version": 3}).status_code == 200

    # Restricted resource + approval + view + revoke
    res_reg = client.post(
        "/api/v1/data-access/resources",
        headers=adm_h,
        json={"resourceCode": "PCAP-001", "name": "Border Capture", "filename": "capture.pcap", "content": "PCAP-HEADER-DATA"},
    )
    assert res_reg.status_code == 201
    res_id = res_reg.get_json()["id"]

    # Denied before approval
    assert client.get(f"/api/v1/data-access/resources/{res_id}/content", headers=anl1_h).status_code == 403

    dar = client.post(
        "/api/v1/data-access/requests",
        headers=anl1_h,
        json={"resourceId": res_id, "reason": "Need packet headers to verify SYN flood source.", "requestedDurationHours": 4},
    )
    assert dar.status_code == 201
    req_id = dar.get_json()["id"]

    assert client.post(f"/api/v1/admin/data-access/{req_id}/approve", headers=adm_h, json={"durationHours": 2}).status_code == 200
    assert client.get(f"/api/v1/data-access/resources/{res_id}/content", headers=anl1_h).status_code == 200
    # Analyst 2 still denied
    assert client.get(f"/api/v1/data-access/resources/{res_id}/content", headers=anl2_h).status_code == 403

    # Revoke -> immediate 403
    assert client.post(f"/api/v1/admin/data-access/{req_id}/revoke", headers=adm_h, json={"reason": "Investigation ended"}).status_code == 200
    assert client.get(f"/api/v1/data-access/resources/{res_id}/content", headers=anl1_h).status_code == 403

    # CSV exports & dashboard snapshot
    exp = client.get("/api/v1/admin/exports/audit-logs", headers=adm_h)
    assert exp.status_code == 200
    assert "text/csv" in exp.content_type
    assert client.get("/api/v1/admin/exports/audit-logs", headers=anl1_h).status_code == 403
    assert client.get("/api/v1/admin/dashboard/snapshot", headers=adm_h).status_code == 200


def test_seed_script_env_and_refuses_nonempty(tmp_path, monkeypatch):
    seed_db = tmp_path / "seed_only.db"
    monkeypatch.setenv("NIDS_SECRET_KEY", "b" * 64)
    monkeypatch.setenv("NIDS_DB_PATH", str(seed_db))
    monkeypatch.setattr(config, "SECRET_KEY", "b" * 64)
    monkeypatch.setattr(config, "DB_PATH", seed_db)
    monkeypatch.setenv("ADMIN_USERNAME", "secadmin")
    monkeypatch.setenv("ADMIN_EMAIL", "secadmin@campus.edu")
    monkeypatch.setenv("ADMIN_PASSWORD", "SeedAdmin#2026!")
    monkeypatch.setenv("ANALYST1_USERNAME", "sec_an1")
    monkeypatch.setenv("ANALYST1_EMAIL", "an1@campus.edu")
    monkeypatch.setenv("ANALYST1_PASSWORD", "SeedAnalyst1#2026!")
    monkeypatch.setenv("ANALYST2_USERNAME", "sec_an2")
    monkeypatch.setenv("ANALYST2_EMAIL", "an2@campus.edu")
    monkeypatch.setenv("ANALYST2_PASSWORD", "SeedAnalyst2#2026!")

    created = seed.seed_initial_accounts(interactive=False)
    assert created == ["secadmin", "sec_an1", "sec_an2"]
    with pytest.raises(RuntimeError):
        seed.seed_initial_accounts(interactive=False)
