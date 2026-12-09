"""Detector interface for NIDS (backend/detector.py).

Supports:
1. Custom trained model artifacts dropped directly into backend/models/ (.pkl / .joblib)
2. Trained NSL-KDD ML/DL models in ml/models/ via ml.src.predict (XGBoost, Random Forest,
   BiLSTM, Tabular Transformer, and Soft-Voting Ensemble) with TreeSHAP / Captum DeepLIFT.

Never fabricates or simulates predictions when no real artifact is present.
"""

import os
import pickle
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import config

DEFAULT_MODELS_DIR = config.BASE_DIR / "models"
MODELS_DIR = DEFAULT_MODELS_DIR
ML_MODELS_DIR = config.REPO_ROOT / "ml" / "models"
ML_FEATURE_NAMES_PATH = config.REPO_ROOT / "ml" / "data" / "processed" / "feature_names.txt"
ML_REPORTS_METRICS_PATH = config.REPO_ROOT / "ml" / "reports" / "metrics.json"
SUPPORTED_EXTENSIONS = (".pkl", ".joblib", ".pt", ".onnx")

MODEL_SPECS: Dict[str, Dict[str, Any]] = {
    "xgboost": {
        "id": "xgboost",
        "ml_type": "xgb",
        "name": "XGBoost",
        "family": "Gradient Boosted Trees",
        "dataset": "NSL-KDD (KDDTrain / KDDTest)",
        "explainer": "TreeSHAP",
        "artifact_5class": "xgb_5class.pkl",
        "artifact_binary": "xgb_binary.pkl",
        "description": "Gradient-boosted decision tree classifier (best 5-class KDDTest accuracy and U2R F1) with TreeSHAP feature attributions.",
    },
    "random-forest": {
        "id": "random-forest",
        "ml_type": "rf",
        "name": "Random Forest",
        "family": "Classical ML (Ensemble)",
        "dataset": "NSL-KDD (KDDTrain / KDDTest)",
        "explainer": "TreeSHAP",
        "artifact_5class": "rf_5class.pkl",
        "artifact_binary": "rf_binary.pkl",
        "description": "300-tree Random Forest classifier for tabular NSL-KDD flow classification with TreeSHAP explanations.",
    },
    "lstm": {
        "id": "lstm",
        "ml_type": "lstm",
        "name": "BiLSTM",
        "family": "Deep Learning (Sequence)",
        "dataset": "NSL-KDD (KDDTrain / KDDTest)",
        "explainer": "DeepLIFT",
        "artifact_5class": "lstm_5class.pt",
        "artifact_binary": "lstm_binary.pt",
        "description": "PyTorch Bidirectional LSTM over learned feature tokens (best binary KDDTest accuracy) with Captum DeepLIFT attributions.",
    },
    "transformer": {
        "id": "transformer",
        "ml_type": "transformer",
        "name": "Tabular Transformer",
        "family": "Deep Learning (Attention)",
        "dataset": "NSL-KDD (KDDTrain / KDDTest)",
        "explainer": "DeepLIFT",
        "artifact_5class": "transformer_5class.pt",
        "artifact_binary": "transformer_binary.pt",
        "description": "PyTorch self-attention Transformer encoder over learned tabular feature tokens with Captum DeepLIFT attributions.",
    },
}

MODEL_ID_ALIASES: Dict[str, str] = {
    "xgb": "xgboost",
    "xgboost": "xgboost",
    "xgb_5class": "xgboost",
    "xgb-5class": "xgboost",
    "xgb_binary": "xgboost",
    "rf": "random-forest",
    "random-forest": "random-forest",
    "random_forest": "random-forest",
    "rf_5class": "random-forest",
    "rf-5class": "random-forest",
    "rf_binary": "random-forest",
    "lstm": "lstm",
    "bilstm": "lstm",
    "lstm_5class": "lstm",
    "lstm-5class": "lstm",
    "lstm_binary": "lstm",
    "transformer": "transformer",
    "tabtransformer": "transformer",
    "transformer_5class": "transformer",
    "transformer-5class": "transformer",
    "transformer_binary": "transformer",
    "ensemble": "ensemble",
    "rule-based": "rule-based",
    "rule_based": "rule-based",
}

ENSEMBLE_MEMBER_ORDER = ("xgboost", "random-forest", "lstm", "transformer")

_ML_CACHE_LOCK = threading.RLock()
_ML_ARTIFACT_CACHE: Dict[Tuple[str, str, str], Dict[str, Any]] = {}


class DetectorNotLoadedError(RuntimeError):
    """Raised when predict() is called without a real loaded model artifact."""


def resolve_model_id(raw_id: Optional[str]) -> Optional[str]:
    """Normalize external model identifiers (e.g. 'xgb' -> 'xgboost', 'rf' -> 'random-forest')."""
    if raw_id is None:
        return None
    key = str(raw_id).strip().lower()
    if not key:
        return None
    return MODEL_ID_ALIASES.get(key)


def normalize_scope(raw_scope: Optional[str]) -> str:
    """Normalize task/scope parameter into '5class' or 'binary'."""
    key = str(raw_scope or "5class").strip().lower()
    if key in ("binary", "2-class", "2class"):
        return "binary"
    return "5class"


def _load_ml_predict_module():
    repo_str = str(config.REPO_ROOT)
    if repo_str not in sys.path:
        sys.path.insert(0, repo_str)
    from ml.src import predict as ml_predict  # type: ignore

    return ml_predict


def _read_active_model_from_db(default: str = "xgboost") -> str:
    """Safely read active_model_id from SQLite without creating an empty DB before init_db()."""
    try:
        if not config.DB_PATH.exists():
            return default
        import db

        conn = db.get_connection()
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'active_model_id'"
            ).fetchone()
            if row and row["value"]:
                resolved = resolve_model_id(row["value"])
                if resolved:
                    return resolved
        finally:
            conn.close()
    except Exception:
        pass
    return default


def _load_single_ml_bundle(ml_models_dir: Path, model_id: str, scope: str) -> Dict[str, Any]:
    cache_key = (str(ml_models_dir.resolve()), model_id, scope)
    with _ML_CACHE_LOCK:
        if cache_key in _ML_ARTIFACT_CACHE:
            return _ML_ARTIFACT_CACHE[cache_key]

        spec = MODEL_SPECS[model_id]
        ml_type = spec["ml_type"]
        art_name = spec["artifact_binary"] if scope == "binary" else spec["artifact_5class"]
        model_path = ml_models_dir / art_name
        scaler_path = ml_models_dir / "scaler.pkl"
        if not (model_path.exists() and scaler_path.exists() and ML_FEATURE_NAMES_PATH.exists()):
            raise DetectorNotLoadedError(
                f"Trained ML artifact '{art_name}' or scaler/feature_names missing in {ml_models_dir}."
            )

        explainer_path: Optional[Path] = None
        if scope == "5class" and ml_type in ("xgb", "rf"):
            candidate = ml_models_dir / f"explainer_{ml_type}.pkl"
            if candidate.exists():
                explainer_path = candidate

        ml_predict = _load_ml_predict_module()
        model, scaler, explainer, feature_names = ml_predict.load_artifacts(
            model_type=ml_type,
            scope=scope,
            model_path=str(model_path),
            scaler_path=str(scaler_path),
            explainer_path=str(explainer_path) if explainer_path else None,
            feature_names_path=str(ML_FEATURE_NAMES_PATH),
        )
        bundle = {
            "kind": "single",
            "model_id": model_id,
            "ml_type": ml_type,
            "scope": scope,
            "artifact_path": model_path,
            "model": model,
            "scaler": scaler,
            "explainer": explainer,
            "feature_names": feature_names,
            "explainer_name": spec["explainer"],
        }
        _ML_ARTIFACT_CACHE[cache_key] = bundle
        return bundle


def _load_ml_bundle(ml_models_dir: Path, model_id: str, scope: str) -> Dict[str, Any]:
    if model_id != "ensemble":
        return _load_single_ml_bundle(ml_models_dir, model_id, scope)

    cache_key = (str(ml_models_dir.resolve()), "ensemble", scope)
    with _ML_CACHE_LOCK:
        if cache_key in _ML_ARTIFACT_CACHE:
            return _ML_ARTIFACT_CACHE[cache_key]

        members: List[Dict[str, Any]] = []
        errors: List[str] = []
        for mid in ENSEMBLE_MEMBER_ORDER:
            try:
                members.append(_load_single_ml_bundle(ml_models_dir, mid, scope))
            except Exception as exc:
                errors.append(f"{mid}: {exc}")

        if not members:
            raise DetectorNotLoadedError(
                "No ensemble member models could be loaded: " + "; ".join(errors)
            )

        # Prefer TreeSHAP from XGBoost, then RF, else first member with DeepLIFT
        explainer_member = next((m for m in members if m.get("explainer") is not None), members[0])
        bundle = {
            "kind": "ensemble",
            "model_id": "ensemble",
            "scope": scope,
            "artifact_path": explainer_member["artifact_path"],
            "members": members,
            "scaler": members[0]["scaler"],
            "feature_names": members[0]["feature_names"],
            "explainer_model": explainer_member["model"],
            "explainer": explainer_member.get("explainer"),
            "explainer_name": explainer_member.get("explainer_name", "TreeSHAP"),
        }
        _ML_ARTIFACT_CACHE[cache_key] = bundle
        return bundle


def _format_top_features(
    feature_names: List[str],
    raw_row_vals: Any,
    attr_vec: Any,
    top_n: int = 5,
) -> List[Dict[str, Any]]:
    import numpy as np

    top_idx = np.argsort(np.abs(attr_vec))[-top_n:][::-1]
    return [
        {
            "feature": feature_names[int(i)],
            "value": round(float(raw_row_vals[int(i)]), 4),
            "contribution": round(float(attr_vec[int(i)]), 4),
        }
        for i in top_idx
    ]


def _extract_shap_row(shap_values: Any, row_idx: int, class_int: int) -> Any:
    if isinstance(shap_values, list):
        return shap_values[class_int][row_idx]
    if getattr(shap_values, "ndim", 2) == 3:
        return shap_values[row_idx, :, class_int]
    return shap_values[row_idx]


def _bundle_predict_batch(
    bundle: Dict[str, Any],
    rows: List[Dict[str, Any]],
    explain: bool = True,
    top_n: int = 5,
    max_explain: int = 250,
) -> List[Dict[str, Any]]:
    if not rows:
        return []

    import numpy as np
    import pandas as pd

    ml_predict = _load_ml_predict_module()
    scope = bundle["scope"]
    labels = ml_predict.BINARY_NAMES if scope == "binary" else ml_predict.CLASS_NAMES
    feature_names = bundle["feature_names"]
    scaler = bundle["scaler"]

    X_raw_df = ml_predict._encode_dataframe(pd.DataFrame(rows), feature_names)
    X_scaled = scaler.transform(X_raw_df)
    X_raw_vals = X_raw_df.to_numpy(dtype=np.float32)

    if bundle["kind"] == "ensemble":
        probs_sum = None
        for member in bundle["members"]:
            p = member["model"].predict_proba(X_scaled)
            probs_sum = p if probs_sum is None else (probs_sum + p)
        probs = probs_sum / float(len(bundle["members"]))
    else:
        model = bundle["model"]
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(X_scaled)
        else:
            pred_only = model.predict(X_scaled)
            probs = np.zeros((len(rows), len(labels)), dtype=np.float64)
            for idx, cls_i in enumerate(pred_only):
                probs[idx, int(cls_i)] = 1.0

    if scope == "5class" and probs.shape[1] == len(ml_predict.CALIBRATION_WEIGHTS):
        pred_ints = np.argmax(probs * ml_predict.CALIBRATION_WEIGHTS, axis=1)
    else:
        pred_ints = np.argmax(probs, axis=1)

    attributions_by_row: Dict[int, Tuple[str, List[Dict[str, Any]]]] = {}
    if explain:
        attack_indices = [i for i, ci in enumerate(pred_ints) if labels[int(ci)] != "Normal"]
        explain_indices = attack_indices[:max_explain] if attack_indices else ([0] if len(rows) == 1 else [])
        if explain_indices:
            exp_model = bundle["explainer_model"] if bundle["kind"] == "ensemble" else bundle["model"]
            explainer = bundle.get("explainer")
            if explainer is not None:
                shap_matrix = explainer.shap_values(X_scaled[explain_indices])
                for pos, orig_idx in enumerate(explain_indices):
                    cls_i = int(pred_ints[orig_idx])
                    vec = _extract_shap_row(shap_matrix, pos, cls_i)
                    attributions_by_row[orig_idx] = (
                        "TreeSHAP",
                        _format_top_features(feature_names, X_raw_vals[orig_idx], vec, top_n=top_n),
                    )
            elif hasattr(exp_model, "explain_deeplift"):
                for orig_idx in explain_indices:
                    cls_i = int(pred_ints[orig_idx])
                    try:
                        vec = exp_model.explain_deeplift(X_scaled[orig_idx : orig_idx + 1], cls_i)
                        attributions_by_row[orig_idx] = (
                            "DeepLIFT",
                            _format_top_features(feature_names, X_raw_vals[orig_idx], vec, top_n=top_n),
                        )
                    except Exception:
                        pass

    results: List[Dict[str, Any]] = []
    for idx in range(len(rows)):
        cls_i = int(pred_ints[idx])
        label = labels[cls_i]
        row_probs = probs[idx]
        confidence = round(min(max(float(row_probs[cls_i]), 0.0), 1.0), 4)
        probs_dict = {
            str(lbl): round(min(max(float(p), 0.0), 1.0), 4)
            for lbl, p in zip(labels, row_probs)
        }
        exp_name, top_feats = attributions_by_row.get(idx, ("", []))
        results.append(
            {
                "label": label,
                "confidence": confidence,
                "probabilities": probs_dict,
                "explainer": exp_name,
                "top_features": top_feats,
            }
        )
    return results


def is_ml_model_available(model_id: str, scope: str = "5class", ml_models_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Check whether a trained ML model artifact exists and its runtime libraries import cleanly."""
    base = Path(ml_models_dir or ML_MODELS_DIR)
    canonical = resolve_model_id(model_id)
    if canonical not in MODEL_SPECS:
        return {"available": False, "reason": "Unsupported model."}
    spec = MODEL_SPECS[canonical]
    art_name = spec["artifact_binary"] if scope == "binary" else spec["artifact_5class"]
    art_path = base / art_name
    scaler_ok = (base / "scaler.pkl").exists() and ML_FEATURE_NAMES_PATH.exists()
    if not art_path.exists() or not scaler_ok:
        return {"available": False, "reason": f"Missing {art_name} or scaler."}

    if spec["ml_type"] in ("lstm", "transformer"):
        try:
            import torch  # noqa: F401
        except Exception:
            return {"available": False, "reason": "PyTorch is not installed in backend environment."}
    return {"available": True, "artifact": art_name, "sizeBytes": art_path.stat().st_size}


class Detector:
    """Wrapper around trained NIDS model artifacts in backend/models/ or ml/models/."""

    def __init__(
        self,
        models_dir: Optional[Path] = None,
        ml_models_dir: Optional[Path] = None,
        active_model_id: Optional[str] = None,
    ) -> None:
        is_default_dir = models_dir is None and Path(MODELS_DIR) == DEFAULT_MODELS_DIR
        self.models_dir = Path(models_dir or MODELS_DIR)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self._allow_ml_registry = (ml_models_dir is not None) or is_default_dir
        self.ml_models_dir = Path(ml_models_dir or ML_MODELS_DIR)
        self._explicit_model_id = resolve_model_id(active_model_id)

        self._model: Any = None
        self._artifact_path: Optional[Path] = None
        self._backend_kind: str = "none"  # "custom" | "ml" | "rule-based" | "none"
        self._active_model_id: str = "rule-based"
        self._loaded_cache_key: Optional[Tuple[Any, ...]] = None
        self.reload()

    def _find_artifact(self) -> Optional[Path]:
        if not self.models_dir.exists():
            return None
        for p in sorted(self.models_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS:
                return p
        return None

    def reload(self, force: bool = False) -> bool:
        custom_artifact = self._find_artifact()
        if custom_artifact is not None:
            stat_mtime = custom_artifact.stat().st_mtime_ns
            cache_key = ("custom", str(custom_artifact.resolve()), stat_mtime)
            if not force and cache_key == self._loaded_cache_key and self._model is not None:
                return True

            self._model = None
            self._artifact_path = custom_artifact
            suffix = custom_artifact.suffix.lower()
            if suffix == ".pkl":
                try:
                    with custom_artifact.open("rb") as fh:
                        self._model = pickle.load(fh)
                except Exception:
                    import joblib

                    self._model = joblib.load(custom_artifact)
                self._backend_kind = "custom"
                self._active_model_id = custom_artifact.stem
                self._loaded_cache_key = cache_key
                return True
            if suffix == ".joblib":
                try:
                    import joblib  # type: ignore

                    self._model = joblib.load(custom_artifact)
                    self._backend_kind = "custom"
                    self._active_model_id = custom_artifact.stem
                    self._loaded_cache_key = cache_key
                    return True
                except Exception:
                    self._model = None
                    self._backend_kind = "none"
                    self._loaded_cache_key = None
                    return False

            self._model = None
            self._backend_kind = "none"
            self._loaded_cache_key = None
            return False

        if self._allow_ml_registry and self.ml_models_dir.exists():
            chosen = self._explicit_model_id or _read_active_model_from_db(default="xgboost")
            if chosen == "rule-based":
                self._model = None
                self._artifact_path = None
                self._backend_kind = "rule-based"
                self._active_model_id = "rule-based"
                self._loaded_cache_key = ("rule-based",)
                return False

            cache_key = ("ml", str(self.ml_models_dir.resolve()), chosen, "5class")
            if not force and cache_key == self._loaded_cache_key and self._model is not None:
                return True

            try:
                bundle = _load_ml_bundle(self.ml_models_dir, chosen, "5class")
                self._model = bundle
                self._artifact_path = bundle["artifact_path"]
                self._backend_kind = "ml"
                self._active_model_id = chosen
                self._loaded_cache_key = cache_key
                return True
            except Exception:
                # Fallback to xgboost if chosen model (e.g. deep model missing torch) couldn't load
                if chosen != "xgboost":
                    try:
                        bundle = _load_ml_bundle(self.ml_models_dir, "xgboost", "5class")
                        self._model = bundle
                        self._artifact_path = bundle["artifact_path"]
                        self._backend_kind = "ml"
                        self._active_model_id = "xgboost"
                        self._loaded_cache_key = ("ml", str(self.ml_models_dir.resolve()), "xgboost", "5class")
                        return True
                    except Exception:
                        pass

        self._model = None
        self._artifact_path = None
        self._backend_kind = "none"
        self._active_model_id = "rule-based"
        self._loaded_cache_key = None
        return False

    def is_loaded(self) -> bool:
        return self._model is not None

    def status(self) -> str:
        return "loaded" if self.is_loaded() else "no_detector_loaded"

    def active_model_id(self) -> str:
        return self._active_model_id

    def artifact_name(self) -> Optional[str]:
        return self._artifact_path.name if (self._model is not None and self._artifact_path) else None

    def _resolve_bundle(self, model_id: Optional[str], scope: str) -> Dict[str, Any]:
        norm_scope = normalize_scope(scope)
        canonical = resolve_model_id(model_id) if model_id else None
        if self._backend_kind == "ml":
            target_id = canonical or self._active_model_id or "xgboost"
            if target_id == "rule-based":
                target_id = "xgboost"
            if (
                isinstance(self._model, dict)
                and self._model.get("model_id") == target_id
                and self._model.get("scope") == norm_scope
            ):
                return self._model
            return _load_ml_bundle(self.ml_models_dir, target_id, norm_scope)
        if self._allow_ml_registry and self.ml_models_dir.exists() and canonical and canonical != "rule-based":
            return _load_ml_bundle(self.ml_models_dir, canonical, norm_scope)
        raise DetectorNotLoadedError(
            "No trained model artifact found in backend/models/ or ml/models/. Status: no_detector_loaded."
        )

    def predict(
        self,
        features: Dict[str, Any],
        model_id: Optional[str] = None,
        scope: str = "5class",
        explain: bool = True,
    ) -> Dict[str, Any]:
        """Run real model inference on a 41-feature dict."""
        if not self.is_loaded() and not (model_id and self._allow_ml_registry):
            raise DetectorNotLoadedError(
                "No trained model artifact found in backend/models/. Status: no_detector_loaded."
            )

        if self._backend_kind == "custom" and model_id is None:
            return self._predict_custom(features)

        bundle = self._resolve_bundle(model_id, scope)
        return _bundle_predict_batch(bundle, [features], explain=explain)[0]

    def predict_batch(
        self,
        rows: List[Dict[str, Any]],
        model_id: Optional[str] = None,
        scope: str = "5class",
        explain: bool = True,
        max_explain: int = 250,
    ) -> List[Dict[str, Any]]:
        """Run vectorized batch inference across CSV rows."""
        if not rows:
            return []
        if not self.is_loaded() and not (model_id and self._allow_ml_registry):
            raise DetectorNotLoadedError(
                "No trained model artifact found in backend/models/. Status: no_detector_loaded."
            )

        if self._backend_kind == "custom" and (model_id is None or not self._allow_ml_registry):
            return [self._predict_custom(row) for row in rows]

        bundle = self._resolve_bundle(model_id, scope)
        return _bundle_predict_batch(bundle, rows, explain=explain, max_explain=max_explain)

    def _predict_custom(self, features: Dict[str, Any]) -> Dict[str, Any]:
        if hasattr(self._model, "predict_flow"):
            return self._model.predict_flow(features)

        vector = [[features.get(k, 0) for k in features]]
        label = str(self._model.predict(vector)[0])
        probs_dict: Dict[str, float] = {}
        confidence = 1.0
        if hasattr(self._model, "predict_proba") and hasattr(self._model, "classes_"):
            probs = self._model.predict_proba(vector)[0]
            probs_dict = {str(cls): round(float(p), 4) for cls, p in zip(self._model.classes_, probs)}
            confidence = round(float(max(probs)), 4)

        top_features: List[Dict[str, Any]] = []
        if hasattr(self._model, "feature_importances_"):
            keys = list(features.keys())
            ranked = sorted(
                zip(keys, self._model.feature_importances_),
                key=lambda x: abs(float(x[1])),
                reverse=True,
            )[:5]
            top_features = [
                {"feature": k, "value": features.get(k), "contribution": round(float(imp), 4)}
                for k, imp in ranked
            ]

        return {
            "label": label,
            "confidence": confidence,
            "probabilities": probs_dict,
            "top_features": top_features,
        }
