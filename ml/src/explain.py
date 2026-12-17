"""
explain.py — TreeSHAP explainability for RF and XGBoost models.

Outputs:
  - ml/reports/shap_summary_rf.png   : global feature importance (RF 5-class)
  - ml/reports/shap_summary_xgb.png  : global feature importance (XGB 5-class)

Usage:
    python ml/src/explain.py
"""

import os
import numpy as np
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE_DIR   = os.path.dirname(os.path.dirname(__file__))
PROC_DIR   = os.path.join(BASE_DIR, "data", "processed")
MODEL_DIR  = os.path.join(BASE_DIR, "models")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def load_feature_names():
    path = os.path.join(PROC_DIR, "feature_names.txt")
    with open(path) as f:
        return [line.strip() for line in f.readlines()]


def build_and_save_explainer(model, model_name):
    import shap
    print(f"\n[SHAP] Building TreeExplainer for {model_name}...")
    explainer = shap.TreeExplainer(model)
    path = os.path.join(MODEL_DIR, f"explainer_{model_name.lower()}.pkl")
    joblib.dump(explainer, path)
    print(f"[OK]  Saved → {path}")
    return explainer


def plot_shap_summary(explainer, X_sample, feature_names, model_name):
    import shap
    print(f"[SHAP] Computing SHAP values for {model_name} (sample of 500 rows)...")
    shap_values = explainer.shap_values(X_sample)

    # For multi-class TreeExplainer:
    # - Older SHAP returns a list of (n_samples, n_features) arrays
    # - Newer SHAP (>= 0.45) returns a 3D ndarray (n_samples, n_features, n_classes)
    if isinstance(shap_values, list):
        shap_abs = np.sum([np.abs(sv) for sv in shap_values], axis=0)
    elif getattr(shap_values, "ndim", 2) == 3:
        shap_abs = np.sum(np.abs(shap_values), axis=2)
    else:
        shap_abs = np.abs(shap_values)

    # Bar summary (mean |SHAP| per feature, top 20)
    mean_abs = shap_abs.mean(axis=0)
    top20_idx = np.argsort(mean_abs)[-20:][::-1]

    fig, ax = plt.subplots(figsize=(10, 7))
    ax.barh(
        [feature_names[i] for i in reversed(top20_idx)],
        [mean_abs[i] for i in reversed(top20_idx)],
        color="#4C8BE2"
    )
    ax.set_xlabel("Mean |SHAP value|")
    ax.set_title(f"Top 20 Features — {model_name} (5-class, all classes)")
    plt.tight_layout()
    out_path = os.path.join(REPORT_DIR, f"shap_summary_{model_name.lower()}.png")
    plt.savefig(out_path, dpi=120)
    plt.close()
    print(f"[IMG] Saved → {out_path}")


def main():
    try:
        import shap
    except ImportError:
        print("[ERR] shap not installed. Run: pip install shap")
        return

    feature_names = load_feature_names()
    test = np.load(os.path.join(PROC_DIR, "test.npz"))
    X_test = test["X"]
    # Use a random 500-row sample for speed
    rng    = np.random.default_rng(42)
    idx    = rng.choice(len(X_test), size=min(500, len(X_test)), replace=False)
    X_samp = X_test[idx]

    for model_name, fname in [("RF", "rf_5class.pkl"), ("XGB", "xgb_5class.pkl")]:
        path = os.path.join(MODEL_DIR, fname)
        if not os.path.exists(path):
            print(f"[SKIP] {fname} not found — run train.py first.")
            continue
        model    = joblib.load(path)
        explainer = build_and_save_explainer(model, model_name)
        plot_shap_summary(explainer, X_samp, feature_names, model_name)

    print("\n[DONE] Explainability complete.")
    print("SHAP explainers saved to ml/models/ — backend can load these.")


if __name__ == "__main__":
    main()
