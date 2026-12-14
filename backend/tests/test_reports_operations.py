"""Integration tests for generated reports, sensors/capture, rules, demo scenarios, and settings."""

import os
import sys
import time
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-new-routes-32bytes")

import config  # noqa: E402
import db  # noqa: E402
from app import create_app  # noqa: E402


@pytest.fixture
def app_ctx(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_nids.db")
    monkeypatch.setattr(config, "SECRET_KEY", "test-secret-key-for-new-routes-32bytes")
    monkeypatch.setattr(config, "NIDS_ENV", "development")
    # seed.py sets this globally when imported by another test module; ensure the
    # default administrator/analyst accounts exist for this isolated database.
    monkeypatch.delenv("NIDS_SKIP_DEFAULT_USERS", raising=False)
    app = create_app()
    app.config.update(TESTING=True)
    return app, app.test_client()


def _login(client, email: str, password: str):
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.get_data(as_text=True)
    body = res.get_json()
    conn = db.get_connection()
    try:
        secret = db.get_user_by_email(conn, email)["mfa_secret"]
    finally:
        conn.close()
    code = pyotp.TOTP(secret).at(time.time())
    verify = client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": body["otpSessionToken"], "otp": code},
    )
    assert verify.status_code == 200, verify.get_data(as_text=True)
    return {"Authorization": f"Bearer {verify.get_json()['token']}"}


def test_reports_roundtrip_and_download(app_ctx):
    _, client = app_ctx
    headers = _login(client, "admin@campus.edu", "admin2026")

    listed = client.get("/api/v1/reports", headers=headers)
    assert listed.status_code == 200
    assert listed.get_json() == []

    created = client.post(
        "/api/v1/reports",
        headers=headers,
        json={"type": "WEEKLY", "format": "PDF", "dateRange": "7d"},
    )
    assert created.status_code == 201, created.get_data(as_text=True)
    report = created.get_json()
    assert report["id"].startswith("RPT-")
    assert report["title"]
    assert report["format"] == "PDF"

    csv_res = client.get(f"/api/v1/reports/{report['id']}/download?format=CSV", headers=headers)
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.content_type
    assert b"alert_id,created_at" in csv_res.data

    pdf_res = client.get(f"/api/v1/reports/{report['id']}/download?format=PDF", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.content_type == "application/pdf"
    assert pdf_res.data.startswith(b"%PDF-1.4")

    again = client.get("/api/v1/reports", headers=headers).get_json()
    assert again[0]["sizeBytes"] > 0


def test_sensors_rules_and_demo_scenarios(app_ctx):
    _, client = app_ctx
    headers = _login(client, "admin@campus.edu", "admin2026")

    sensors = client.get("/api/v1/sensors", headers=headers)
    assert sensors.status_code == 200
    assert isinstance(sensors.get_json(), list) and sensors.get_json()

    rule = client.post(
        "/api/v1/rules",
        headers=headers,
        json={"name": "Block test host", "pattern": "192.168.1.66", "action": "BLOCK"},
    )
    assert rule.status_code == 201, rule.get_data(as_text=True)
    rule_id = rule.get_json()["id"]
    assert client.get("/api/v1/rules", headers=headers).get_json()[0]["id"] == rule_id

    patched = client.patch(
        f"/api/v1/rules/{rule_id}", headers=headers, json={"status": "Paused"}
    )
    assert patched.status_code == 200
    assert patched.get_json()["status"] == "Paused"
    assert client.delete(f"/api/v1/rules/{rule_id}", headers=headers).status_code == 200

    demo = client.post("/api/v1/demo/scenarios/2/run", headers=headers, json={})
    assert demo.status_code == 200, demo.get_data(as_text=True)
    body = demo.get_json()
    assert body["alert_id"] is not None
    assert body["priority"] in ("Low", "Medium", "High")

    alerts = client.get("/api/v1/alerts?perPage=50", headers=headers).get_json()
    assert any(a["id"] == body["alert_id"] for a in alerts["alerts"])

    reset = client.post("/api/v1/demo/reset", headers=headers, json={})
    assert reset.status_code == 200
    assert reset.get_json()["cleared"] >= 1


def test_timeseries_and_camel_case_settings(app_ctx):
    _, client = app_ctx
    headers = _login(client, "admin@campus.edu", "admin2026")

    ts = client.get("/api/v1/stats/timeseries?range=24h", headers=headers)
    assert ts.status_code == 200
    payload = ts.get_json()
    assert isinstance(payload, dict)
    assert "buckets" in payload and isinstance(payload["buckets"], list)

    current = client.get("/api/v1/settings", headers=headers).get_json()
    assert current["mediumThreshold"] == current["medium_threshold"]

    saved = client.put(
        "/api/v1/settings",
        headers=headers,
        json={"mediumThreshold": 0.4, "highThreshold": 0.8, "replaySpeed": 35},
    )
    assert saved.status_code == 200, saved.get_data(as_text=True)
    body = saved.get_json()
    assert body["mediumThreshold"] == 0.4
    assert body["highThreshold"] == 0.8

    reloaded = client.get("/api/v1/settings", headers=headers).get_json()
    assert reloaded["replaySpeed"] == 35
