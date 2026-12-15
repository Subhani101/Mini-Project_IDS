"""Tests for OTP enrollment secret persistence, replay protection, re-enrollment, and leading-zero codes."""

import sys
import time
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import app as app_module
import config
import db


@pytest.fixture()
def otp_client(tmp_path, monkeypatch):
    db_file = tmp_path / "otp_test.db"
    monkeypatch.delenv("NIDS_SKIP_DEFAULT_USERS", raising=False)
    monkeypatch.setenv("NIDS_SECRET_KEY", "c" * 64)
    monkeypatch.setenv("NIDS_DB_PATH", str(db_file))
    monkeypatch.setattr(config, "SECRET_KEY", "c" * 64)
    monkeypatch.setattr(config, "DB_PATH", db_file)

    flask_app = app_module.create_app()
    flask_app.config["TESTING"] = True
    return flask_app.test_client()


def test_two_logins_before_enrollment_return_same_secret(otp_client):
    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"})
    r2 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"})
    assert r1.status_code == 200
    assert r2.status_code == 200
    s1 = r1.get_json()["setup"]["secret"]
    s2 = r2.get_json()["setup"]["secret"]
    assert s1 == s2


def test_correct_totp_code_returns_session_token(otp_client):
    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    code = pyotp.TOTP(r1["setup"]["secret"]).now()
    v = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r1["otpSessionToken"], "otp": code})
    assert v.status_code == 200
    body = v.get_json()
    assert "token" in body
    assert body["user"]["mfaConfirmed"] is True


def test_wrong_code_returns_401_invalid_or_expired(otp_client):
    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    good = pyotp.TOTP(r1["setup"]["secret"]).now()
    bad = "000000" if good != "000000" else "999999"
    v = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r1["otpSessionToken"], "otp": bad})
    assert v.status_code == 401
    assert v.get_json()["error"] == "Invalid or expired verification code."


def test_same_code_used_twice_is_rejected_replay(otp_client):
    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    code = pyotp.TOTP(r1["setup"]["secret"]).now()
    v1 = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r1["otpSessionToken"], "otp": code})
    assert v1.status_code == 200

    # New login, try reusing the exact same code within the same TOTP window
    r2 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    assert "setup" not in r2
    v2 = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r2["otpSessionToken"], "otp": code})
    assert v2.status_code == 401
    assert v2.get_json()["error"] == "Invalid or expired verification code."


def test_expired_pending_token_returns_401_session_expired(otp_client, monkeypatch):
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    code = pyotp.TOTP(r1["setup"]["secret"]).at(clock[0])

    clock[0] += config.OTP_SESSION_SECONDS + 5
    v = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r1["otpSessionToken"], "otp": code})
    assert v.status_code == 401
    assert v.get_json()["error"] == "Session expired. Please sign in again."


def test_reenroll_then_confirm_switches_secret(otp_client, monkeypatch):
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    old_secret = r1["setup"]["secret"]
    sess = otp_client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": r1["otpSessionToken"], "otp": pyotp.TOTP(old_secret).at(clock[0])},
    ).get_json()
    hdrs = {"Authorization": f"Bearer {sess['token']}"}

    re = otp_client.post("/api/v1/auth/otp/reenroll", headers=hdrs).get_json()
    new_secret = re["otpSecret"]
    assert new_secret != old_secret

    clock[0] += 30.0
    conf = otp_client.post(
        "/api/v1/auth/otp/reenroll/confirm",
        headers=hdrs,
        json={"otp": pyotp.TOTP(new_secret).at(clock[0])},
    )
    assert conf.status_code == 200

    # Next login accepts new_secret and rejects old_secret
    clock[0] += 30.0
    r2 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    bad = otp_client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": r2["otpSessionToken"], "otp": pyotp.TOTP(old_secret).at(clock[0])},
    )
    assert bad.status_code == 401
    ok = otp_client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": r2["otpSessionToken"], "otp": pyotp.TOTP(new_secret).at(clock[0])},
    )
    assert ok.status_code == 200


def test_reenroll_without_confirm_keeps_old_secret(otp_client, monkeypatch):
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    old_secret = r1["setup"]["secret"]
    sess = otp_client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": r1["otpSessionToken"], "otp": pyotp.TOTP(old_secret).at(clock[0])},
    ).get_json()

    # Re-enroll without confirming
    otp_client.post("/api/v1/auth/otp/reenroll", headers={"Authorization": f"Bearer {sess['token']}"})

    clock[0] += 30.0
    r2 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    ok = otp_client.post(
        "/api/v1/auth/otp/verify",
        json={"otpSessionToken": r2["otpSessionToken"], "otp": pyotp.TOTP(old_secret).at(clock[0])},
    )
    assert ok.status_code == 200


def test_codes_with_leading_zeros_verify_correctly(otp_client, monkeypatch):
    clock = [1_700_000_000.0]
    monkeypatch.setattr(time, "time", lambda: clock[0])

    r1 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    secret = r1["setup"]["secret"]
    totp = pyotp.TOTP(secret)

    # Find a future timestamp whose 6-digit code starts with '0'
    t = clock[0]
    code = totp.at(t)
    while not code.startswith("0"):
        t += 30.0
        code = totp.at(t)

    clock[0] = t
    # Re-issue pending token at timestamp t
    r2 = otp_client.post("/api/v1/auth/login", json={"email": "analyst01@campus.edu", "password": "nids2026"}).get_json()
    v = otp_client.post("/api/v1/auth/otp/verify", json={"otpSessionToken": r2["otpSessionToken"], "otp": code})
    assert v.status_code == 200
    assert code.startswith("0")
