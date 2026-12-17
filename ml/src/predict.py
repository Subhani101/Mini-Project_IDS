"""
predict.py — Public interface for the backend (Member 2) to call.

Supports all 4 architectures ("xgb", "rf", "lstm", "transformer") across
both "5class" and "binary" scopes, with TreeSHAP for tree models and Captum
DeepLIFT for deep models, plus predict_batch() for CSV analysis jobs.

Usage (from backend):
    from ml.src.predict import load_artifacts, predict, predict_batch

    model, scaler, explainer, feature_names = load_artifacts(model_type="xgb", scope="5class")
    result = predict(features_dict, model, scaler, explainer, feature_names)
"""

import importlib.util
import json
import os
import sys
import joblib
import numpy as np
import pandas as pd

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(SRC_DIR)
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

CALIBRATION_WEIGHTS = np.array([1.0, 1.0, 1.5, 30.0, 30.0], dtype=np.float64)

CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]
BINARY_NAMES = ["Normal", "Attack"]
INT_TO_CLASS = {i: c for i, c in enumerate(CLASS_NAMES)}
CATEGORICAL_COLS = ["protocol_type", "service", "flag"]


def _load_loader_module():
    loader_path = os.path.join(BASE_DIR, "loadunderscoredata.py")
    spec = importlib.util.spec_from_file_location("loadunderscoredata", loader_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {loader_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_artifacts(
    model_type: str = "xgb",
    scope: str = "5class",
    model_path=None,
    scaler_path=None,
    explainer_path=None,
    feature_names_path=None,
):
    """
    Load model, scaler, explainer (TreeSHAP for tree models, None for deep models
    which use Captum DeepLIFT directly) and feature names.
    """
    if model_type not in ("xgb", "rf", "lstm", "transformer"):
        raise ValueError(f"model_type must be one of xgb/rf/lstm/transformer, got {model_type!r}")
    if scope not in ("5class", "binary"):
        raise ValueError(f"scope must be '5class' or 'binary', got {scope!r}")

    ext = "pt" if model_type in ("lstm", "transformer") else "pkl"
    default_model = f"{model_type}_{scope}.{ext}"
    model_path = model_path or os.path.join(BASE_DIR, "models", default_model)
    scaler_path = scaler_path or os.path.join(BASE_DIR, "models", "scaler.pkl")
    feature_names_path = feature_names_path or os.path.join(BASE_DIR, "data", "processed", "feature_names.txt")

    if model_path.endswith(".pt"):
        from deep_models import load_torch_model
        model = load_torch_model(model_path)
        explainer = None  # DeepLIFT runs directly against the PyTorch module
    else:
        model = joblib.load(model_path)
        if scope == "5class":
            default_explainer = f"explainer_{model_type}.pkl"
            explainer_path = explainer_path or os.path.join(BASE_DIR, "models", default_explainer)
            explainer = joblib.load(explainer_path) if os.path.exists(explainer_path) else None
        else:
            explainer = None

    scaler = joblib.load(scaler_path)
    with open(feature_names_path, encoding="utf-8") as f:
        feature_names = [line.strip() for line in f.readlines() if line.strip()]

    return model, scaler, explainer, feature_names


def _encode_dataframe(df_rows: pd.DataFrame, feature_names: list) -> pd.DataFrame:
    """Apply shared feature engineering + one-hot encoding + schema alignment."""
    loader = _load_loader_module()
    engineered = loader.add_engineered_features(df_rows)
    cat_cols = [c for c in CATEGORICAL_COLS if c in engineered.columns]
    encoded = pd.get_dummies(engineered, columns=cat_cols, dtype=np.float32)
    return encoded.reindex(columns=feature_names, fill_value=0).astype(np.float32)


def _compute_attributions(model, explainer, X_scaled: np.ndarray, class_int: int) -> tuple[str, np.ndarray]:
    """Return (explainer_name, 1D attribution vector) using TreeSHAP or DeepLIFT."""
    if hasattr(model, "explain_deeplift"):
        return "DeepLIFT", model.explain_deeplift(X_scaled, class_int)

    if explainer is None:
        return "None", np.zeros(X_scaled.shape[1], dtype=np.float32)

    shap_values = explainer.shap_values(X_scaled)
    if isinstance(shap_values, list):
        vec = shap_values[class_int][0]
    elif getattr(shap_values, "ndim", 2) == 3:
        vec = shap_values[0, :, class_int]
    else:
        vec = shap_values[0]
    return "TreeSHAP", vec


def predict(
    features_dict: dict,
    model,
    scaler,
    explainer,
    feature_names: list,
    top_n: int = 5,
    calibrate: bool = True,
    scope: str = "5class",
) -> dict:
    """Run inference + explanation on a single NSL-KDD feature dict."""
    X_raw_df = _encode_dataframe(pd.DataFrame([features_dict]), feature_names)
    X_scaled = scaler.transform(X_raw_df)

    labels = BINARY_NAMES if scope == "binary" else CLASS_NAMES
    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_scaled)[0]
        if calibrate and scope == "5class" and len(proba) == len(CALIBRATION_WEIGHTS):
            class_int = int(np.argmax(proba * CALIBRATION_WEIGHTS))
        else:
            class_int = int(np.argmax(proba))
        confidence = float(proba[class_int])
    else:
        class_int = int(model.predict(X_scaled)[0])
        confidence = 1.0

    class_name = labels[class_int]
    binary_label = 0 if class_name == "Normal" else 1

    explainer_name, attr_vec = _compute_attributions(model, explainer, X_scaled, class_int)
    X_raw_vals = X_raw_df.to_numpy(dtype=np.float32)[0]
    top_idx = np.argsort(np.abs(attr_vec))[-top_n:][::-1]
    top_features = [
        {
            "feature": feature_names[i],
            "value": float(X_raw_vals[i]),
            "shap": float(attr_vec[i]),
        }
        for i in top_idx
    ]

    return {
        "predicted_class": class_name,
        "binary_label": binary_label,
        "confidence": confidence,
        "explainer": explainer_name,
        "top_shap_features": top_features,
    }


def predict_batch(
    rows: list[dict] | pd.DataFrame,
    model,
    scaler,
    feature_names: list,
    calibrate: bool = True,
    scope: str = "5class",
) -> list[dict]:
    """
    Fast vectorized batch prediction for CSV file analysis jobs (without per-row SHAP
    overhead across thousands of rows).
    """
    df = rows if isinstance(rows, pd.DataFrame) else pd.DataFrame(rows)
    if df.empty:
        return []

    X_raw_df = _encode_dataframe(df, feature_names)
    X_scaled = scaler.transform(X_raw_df)
    labels = BINARY_NAMES if scope == "binary" else CLASS_NAMES

    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(X_scaled)
        if calibrate and scope == "5class" and probs.shape[1] == len(CALIBRATION_WEIGHTS):
            pred_ints = np.argmax(probs * CALIBRATION_WEIGHTS, axis=1)
        else:
            pred_ints = np.argmax(probs, axis=1)
        confidences = probs[np.arange(len(pred_ints)), pred_ints]
    else:
        pred_ints = model.predict(X_scaled)
        confidences = np.ones(len(pred_ints), dtype=np.float32)

    results = []
    for idx, (cls_i, conf) in enumerate(zip(pred_ints, confidences)):
        cls_name = labels[int(cls_i)]
        results.append({
            "row_index": idx,
            "predicted_class": cls_name,
            "binary_label": 0 if cls_name == "Normal" else 1,
            "confidence": float(conf),
        })
    return results


def export_sample_predictions(
    output_path: str | None = None,
    per_class: int = 20,
    model_type: str = "xgb",
) -> str:
    """
    Generate a balanced sample of predictions from KDDTest.parquet (up to per_class
    rows per class = 100 rows total) for backend seed/replay use.
    """
    loader = _load_loader_module()
    test_df = loader._read_parquet(loader.TEST_PATH)
    test_df["actual_class"] = test_df["class"].astype(str).str.strip().str.lower().map(loader.ATTACK_MAP)

    sampled_frames = []
    for cls in CLASS_NAMES:
        subset = test_df[test_df["actual_class"] == cls]
        if len(subset) > 0:
            sampled_frames.append(subset.head(per_class))
    sampled_df = pd.concat(sampled_frames, ignore_index=True)

    model, scaler, explainer, feature_names = load_artifacts(model_type=model_type, scope="5class")
    drop_cols = [c for c in ("class", "classnum", "difficulty", "actual_class") if c in sampled_df.columns]

    records = []
    for idx, row in sampled_df.iterrows():
        raw_features = {k: (v.item() if hasattr(v, "item") else v) for k, v in row.drop(labels=drop_cols).items()}
        pred = predict(raw_features, model, scaler, explainer, feature_names)
        records.append({
            "row_index": int(idx),
            "actual_class": str(row["actual_class"]),
            "raw_label": str(row["class"]),
            "protocol_type": str(row["protocol_type"]),
            "service": str(row["service"]),
            **pred,
        })

    out = output_path or os.path.join(BASE_DIR, "reports", "sample_predictions.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(records, f, indent=2)
    print(f"[OK] Exported {len(records)} sample predictions → {out}")
    return out


# ─── Quick smoke test ─────────────────────────────────────────────────────────
if __name__ == "__main__":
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

    for mtype in ("xgb", "rf", "lstm", "transformer"):
        print(f"Loading artifacts ({mtype})...")
        m, sc, exp, fnames = load_artifacts(model_type=mtype, scope="5class")
        res = predict(sample, m, sc, exp, fnames)
        print(f"  {mtype}: class={res['predicted_class']} conf={res['confidence']:.4f} explainer={res['explainer']}")
    batch_res = predict_batch([sample, sample], m, sc, fnames)
    print(f"  batch test: {len(batch_res)} rows predicted")
    export_sample_predictions()
