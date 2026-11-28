"""
predict.py — Public interface for the backend (Member 2) to call.

This module loads the trained RF 5-class model, scaler, and SHAP explainer
once, then exposes a predict() function that takes a dict of 41 raw NSL-KDD
features and returns a structured prediction with SHAP explanations.

Usage (from backend):
    from ml.src.predict import load_artifacts, predict

    model, scaler, explainer, feature_names = load_artifacts()
    result = predict(features_dict, model, scaler, explainer, feature_names)
"""

import os
import json
import numpy as np
import joblib

BASE_DIR = os.path.dirname(os.path.dirname(__file__))

# ─── Class definitions ────────────────────────────────────────────────────────
CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
INT_TO_CLASS = {i: c for i, c in enumerate(CLASS_NAMES)}

# ─── Categorical columns that need one-hot encoding ───────────────────────────
CATEGORICAL_COLS = ["protocol_type", "service", "flag"]

# Known categories (must match what preprocess.py fitted)
PROTOCOL_TYPES = ["icmp", "tcp", "udp"]
FLAGS = ["OTH", "REJ", "RSTO", "RSTOS0", "RSTR", "S0", "S1", "S2", "S3", "SF", "SH"]
# Service list is long — load from feature_names.txt at runtime


def load_artifacts(
    model_path=None,
    scaler_path=None,
    explainer_path=None,
    feature_names_path=None,
):
    """Load model, scaler, explainer and feature names. Call once at startup."""
    model_path       = model_path       or os.path.join(BASE_DIR, "models", "rf_5class.pkl")
    scaler_path      = scaler_path      or os.path.join(BASE_DIR, "models", "scaler.pkl")
    explainer_path   = explainer_path   or os.path.join(BASE_DIR, "models", "explainer_rf.pkl")
    feature_names_path = feature_names_path or os.path.join(BASE_DIR, "data", "processed", "feature_names.txt")

    model     = joblib.load(model_path)
    scaler    = joblib.load(scaler_path)
    explainer = joblib.load(explainer_path)
    with open(feature_names_path) as f:
        feature_names = [line.strip() for line in f.readlines()]

    return model, scaler, explainer, feature_names


def _encode_features(features_dict: dict, feature_names: list) -> np.ndarray:
    """
    Convert a raw 41-feature dict into the encoded/scaled feature vector
    that the model expects.

    features_dict keys should be the 41 NSL-KDD column names.
    Returns a (1, N) numpy array ready for predict().
    """
    import pandas as pd

    # Build a single-row DataFrame
    row = pd.DataFrame([features_dict])

    # One-hot encode categoricals
    row = pd.get_dummies(row, columns=CATEGORICAL_COLS)

    # Align to the feature names the model was trained on
    row = row.reindex(columns=feature_names, fill_value=0)

    return row.values.astype(np.float32)


def predict(
    features_dict: dict,
    model,
    scaler,
    explainer,
    feature_names: list,
    top_n: int = 5,
) -> dict:
    """
    Run inference on a single NSL-KDD row.

    Args:
        features_dict : dict with 41 raw NSL-KDD feature values (unscaled)
        model         : loaded sklearn/xgboost model
        scaler        : fitted StandardScaler
        explainer     : fitted shap.TreeExplainer
        feature_names : list of feature names (from feature_names.txt)
        top_n         : number of top SHAP features to return

    Returns:
        {
            "predicted_class": "R2L",
            "binary_label": 1,
            "confidence": 0.94,
            "top_shap_features": [
                {"feature": "srv_count", "value": 1.0, "shap": 0.23},
                ...
            ]
        }
    """
    import shap

    # Encode → scale
    X_raw = _encode_features(features_dict, feature_names)
    X_scaled = scaler.transform(X_raw)

    # Predict
    class_int = int(model.predict(X_scaled)[0])
    class_name = INT_TO_CLASS[class_int]
    binary_label = 0 if class_name == "Normal" else 1

    # Confidence (probability of predicted class)
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_scaled)[0]
        confidence = float(proba[class_int])
    else:
        confidence = 1.0

    # SHAP top features
    shap_values = explainer.shap_values(X_scaled)
    if isinstance(shap_values, list):
        # Multi-class RF: pick the class-specific SHAP array
        class_shap = shap_values[class_int][0]
    else:
        class_shap = shap_values[0]

    top_idx = np.argsort(np.abs(class_shap))[-top_n:][::-1]
    top_features = [
        {
            "feature": feature_names[i],
            "value":   float(X_raw[0][i]),
            "shap":    float(class_shap[i]),
        }
        for i in top_idx
    ]

    return {
        "predicted_class":   class_name,
        "binary_label":      binary_label,
        "confidence":        confidence,
        "top_shap_features": top_features,
    }


# ─── Quick smoke test ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    import json

    # Sample feature dict (a typical normal connection)
    sample = {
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

    print("Loading artifacts...")
    model, scaler, explainer, feature_names = load_artifacts()
    print("Running prediction on sample row...")
    result = predict(sample, model, scaler, explainer, feature_names)
    print(json.dumps(result, indent=2))
