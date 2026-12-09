"""Integration tests verifying trained ML models from ml/models/ work through the Flask backend."""

import io
import os
import sys
import tempfile
from pathlib import Path

import pyotp
import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("NIDS_SECRET_KEY", "test-secret-key-for-ml-integration-32b")

import config  # noqa: E402
import db  # noqa: E402
import detector  # noqa: E402
from app import create_app  # noqa: E402
from monitor_service import monitor_service  # noqa: E402


def _has_tree_ml_artifacts() -> bool:
    return (
        (detector.ML_MODELS_DIR / "xgb_5class.pkl").exists()
        and (detector.ML_MODELS_DIR / "rf_5class.pkl").exists()
        and (detector.ML_MODELS_DIR / "scaler.pkl").exists()
        and detector.ML_FEATURE_NAMES_PATH.exists()
    )


@pytest.fixture()
def ml_client_env(monkeypatch):
    if not _has_tree_ml_artifacts():
        pytest.skip("Trained ML artifacts not present in ml/models/")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        monkeypatch.setattr(config, "DB_PATH", tmp_path / "test_ml_nids.db")
        monkeypatch.setattr(config, "SECRET_KEY", "test-secret-key-for-ml-integration-32b")
        monkeypatch.setattr(detector, "MODELS_DIR", detector.DEFAULT_MODELS_DIR)
        monitor_service._detector = detector.Detector()

        app = create_app()
        yield app.test_client()

        monitor_service._detector = detector.Detector()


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


def test_models_endpoint_reports_trained_benchmarks_and_switching(ml_client_env):
    client = ml_client_env
    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    res = client.get("/api/v1/models", headers=headers)
    assert res.status_code == 200
    body = res.get_json()
    assert body["detectorStatus"] == "loaded"
    assert len(body["trainedArtifacts"]) >= 4

    by_id = {m["id"]: m for m in body["models"]}
    assert by_id["xgboost"]["trained"] is True
    assert by_id["xgboost"]["accuracy"] == pytest.approx(0.8048, abs=1e-3)
    assert by_id["random-forest"]["trained"] is True
    assert by_id["random-forest"]["accuracy"] == pytest.approx(0.7915, abs=1e-3)
    assert by_id["lstm"]["trained"] is True
    assert by_id["lstm"]["accuracy"] == pytest.approx(0.7797, abs=1e-3)
    assert by_id["transformer"]["trained"] is True
    assert by_id["transformer"]["accuracy"] == pytest.approx(0.7711, abs=1e-3)

    sw = client.post("/api/v1/models/active", headers=headers, json={"modelId": "random-forest"})
    assert sw.status_code == 200
    assert sw.get_json()["activeModelId"] == "random-forest"
    assert sw.get_json()["detector_status"] == "loaded"
    assert monitor_service._detector.active_model_id() == "random-forest"

    # Switch to rule-based and verify fallback status
    rb = client.put("/api/v1/models/rule-based/activate", headers=headers)
    assert rb.status_code == 200
    assert rb.get_json()["activeModelId"] == "rule-based"
    assert rb.get_json()["detector_status"] == "no_detector_loaded"


def test_analyse_csv_with_real_ml_models_and_shap(ml_client_env):
    client = ml_client_env
    tok = _login(client, "admin@campus.edu", "admin2026")
    headers = {"Authorization": f"Bearer {tok}"}

    csv_content = (
        "duration,protocol_type,service,flag,src_bytes,dst_bytes,land,wrong_fragment,urgent,hot,"
        "num_failed_logins,logged_in,num_compromised,root_shell,su_attempted,num_root,"
        "num_file_creations,num_shells,num_access_files,num_outbound_cmds,is_host_login,is_guest_login,"
        "count,srv_count,serror_rate,srv_serror_rate,rerror_rate,srv_rerror_rate,same_srv_rate,diff_srv_rate,"
        "srv_diff_host_rate,dst_host_count,dst_host_srv_count,dst_host_same_srv_rate,dst_host_diff_srv_rate,"
        "dst_host_same_src_port_rate,dst_host_srv_diff_host_rate,dst_host_serror_rate,dst_host_srv_serror_rate,"
        "dst_host_rerror_rate,dst_host_srv_rerror_rate\n"
        "0,tcp,http,SF,232,8153,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,1,1,0,0,0,0,1,0,0,255,255,1,0,0,0,0,0,0,0\n"
        "0,tcp,private,S0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,123,6,1,1,0,0,0.05,0.07,0,255,26,0.1,0.05,0,0,1,1,0,0\n"
    )

    for model_name in ("xgboost", "rf", "lstm", "transformer", "ensemble"):
        up = client.post(
            "/api/v1/analyse/file",
            headers=headers,
            data={
                "file": (io.BytesIO(csv_content.encode("utf-8")), "sample.csv"),
                "task": "5-class",
                "model": model_name,
                "explanations": "true",
            },
            content_type="multipart/form-data",
        )
        assert up.status_code == 200
        payload = up.get_json()
        assert payload["totalRows"] == 2
        assert payload["detector_status"] == "loaded"
        assert payload["alerts_created"] >= 1
        assert len(payload["rows"]) == 2
        assert payload["alerts"][0]["top_features"]
        assert "contribution" in payload["alerts"][0]["top_features"][0]

    # Live monitor batch pipeline with real ML model
    client.post("/api/v1/models/active", headers=headers, json={"modelId": "xgboost"})
    mon_res = monitor_service.process_flow_batch(
        [
            {"src_ip": "192.168.13.20", "dst_ip": "192.168.13.113", "src_port": 50001, "dst_port": 80, "protocol": "TCP", "packets": 4, "bytes": 1200, "tcp_flags": {"SYN": 1, "ACK": 3, "FIN": 1}},
            {"src_ip": "192.168.13.99", "dst_ip": "192.168.13.113", "src_port": 50002, "dst_port": 80, "protocol": "TCP", "packets": 10, "bytes": 600, "tcp_flags": {"SYN": 10, "ACK": 0}},
        ],
        local_ip="192.168.13.113",
    )
    assert mon_res["allowed_count"] + len(mon_res["alerts"]) == 2

    # Binary mode check
    up_bin = client.post(
        "/api/v1/analyse/file",
        headers=headers,
        data={
            "file": (io.BytesIO(csv_content.encode("utf-8")), "sample_bin.csv"),
            "task": "binary",
            "model": "xgboost",
            "explanations": "false",
        },
        content_type="multipart/form-data",
    )
    assert up_bin.status_code == 200
    assert up_bin.get_json()["task"] == "binary"
    assert up_bin.get_json()["totalRows"] == 2
