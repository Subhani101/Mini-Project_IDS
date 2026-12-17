"""
test_ml.py — Smoke & contract tests for the NIDS ML pipeline.

Run with:
    pytest ml/tests/test_ml.py -v
"""

import importlib.util
import json
import os
import sys
import numpy as np
import pytest

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(ML_DIR)
SRC_DIR = os.path.join(ML_DIR, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from predict import load_artifacts, predict, predict_batch, CLASS_NAMES


def _load_loader():
    path = os.path.join(ML_DIR, "loadunderscoredata.py")
    spec = importlib.util.spec_from_file_location("loadunderscoredata", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SAMPLE_FLOW = {
    "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
    "src_bytes": 232, "dst_bytes": 8153, "land": 0, "wrong_fragment": 0,
    "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 1,
    "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
    "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
    "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
    "count": 1, "srv_count": 1, "serror_rate": 0.0, "srv_serror_rate": 0.0,
    "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
    "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 255,
    "dst_host_srv_count": 255, "dst_host_same_srv_rate": 1.0,
    "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
    "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
    "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
    "dst_host_srv_rerror_rate": 0.0,
}


def test_parquet_loading_and_alignment():
    train_pq = os.path.join(REPO_DIR, "archive", "KDDTrain.parquet")
    test_pq = os.path.join(REPO_DIR, "archive", "KDDTest.parquet")
    if not (os.path.exists(train_pq) and os.path.exists(test_pq)):
        pytest.skip("archive/*.parquet not present locally")

    loader = _load_loader()
    X_tr, X_te, y_tr, y_te, _ = loader.load_and_align_datasets(train_pq, test_pq)

    assert X_tr.shape[1] == X_te.shape[1] == 128
    assert X_tr.columns.tolist() == X_te.columns.tolist()
    assert not X_tr.isna().any().any()
    assert not X_te.isna().any().any()
    assert set(y_tr.unique()) == set(CLASS_NAMES)
    assert set(y_te.unique()) == set(CLASS_NAMES)


def test_engineered_features_present():
    import pandas as pd
    loader = _load_loader()
    df = pd.DataFrame([SAMPLE_FLOW])
    out = loader.add_engineered_features(df)
    for col in ("log_src_bytes", "log_dst_bytes", "byte_ratio", "priv_ops", "login_risk"):
        assert col in out.columns
        assert np.isfinite(out[col].iloc[0])


@pytest.mark.parametrize("model_type,expected_explainer", [
    ("xgb", "TreeSHAP"),
    ("rf", "TreeSHAP"),
    ("lstm", "DeepLIFT"),
    ("transformer", "DeepLIFT"),
])
def test_predict_all_four_models(model_type, expected_explainer):
    ext = "pt" if model_type in ("lstm", "transformer") else "pkl"
    model_file = os.path.join(ML_DIR, "models", f"{model_type}_5class.{ext}")
    if not os.path.exists(model_file):
        pytest.skip(f"{model_file} not trained locally")

    model, scaler, explainer, feature_names = load_artifacts(model_type=model_type, scope="5class")
    res = predict(SAMPLE_FLOW, model, scaler, explainer, feature_names, top_n=5)

    assert res["predicted_class"] in CLASS_NAMES
    assert res["binary_label"] in (0, 1)
    assert 0.0 <= res["confidence"] <= 1.0
    assert res["explainer"] == expected_explainer
    assert len(res["top_shap_features"]) == 5
    for feat in res["top_shap_features"]:
        assert set(feat.keys()) == {"feature", "value", "shap"}


def test_predict_batch_matches_contract():
    model_file = os.path.join(ML_DIR, "models", "xgb_5class.pkl")
    if not os.path.exists(model_file):
        pytest.skip("xgb_5class.pkl not trained locally")

    model, scaler, _, feature_names = load_artifacts(model_type="xgb", scope="5class")
    out = predict_batch([SAMPLE_FLOW, SAMPLE_FLOW, SAMPLE_FLOW], model, scaler, feature_names)
    assert len(out) == 3
    for i, item in enumerate(out):
        assert item["row_index"] == i
        assert item["predicted_class"] in CLASS_NAMES
        assert item["binary_label"] in (0, 1)
        assert 0.0 <= item["confidence"] <= 1.0


def test_reports_artifacts_exist_and_valid():
    metrics_json = os.path.join(ML_DIR, "reports", "metrics.json")
    samples_json = os.path.join(ML_DIR, "reports", "sample_predictions.json")
    assert os.path.exists(metrics_json)
    assert os.path.exists(samples_json)

    with open(metrics_json, encoding="utf-8") as f:
        metrics = json.load(f)
    assert len(metrics) >= 8

    with open(samples_json, encoding="utf-8") as f:
        samples = json.load(f)
    assert len(samples) == 100
    assert {s["actual_class"] for s in samples} == set(CLASS_NAMES)
