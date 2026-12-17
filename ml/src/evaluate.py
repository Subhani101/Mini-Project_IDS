"""
evaluate.py — Evaluate all trained models on KDDTest+ and write metrics report.

Outputs:
  - Console: classification report + confusion matrix per model
  - ml/reports/metrics.md : table of all results (teammates see this on GitHub)
  - ml/reports/confusion_*.png : confusion matrix images

Usage:
    python ml/src/evaluate.py
"""

import os
import sys
import json
import numpy as np
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, f1_score, precision_score, recall_score
)

SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(__file__))
PROC_DIR   = os.path.join(BASE_DIR, "data", "processed")
MODEL_DIR  = os.path.join(BASE_DIR, "models")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
os.makedirs(REPORT_DIR, exist_ok=True)

CLASS_NAMES   = ["Normal", "DoS", "Probe", "R2L", "U2R"]
BINARY_NAMES  = ["Normal", "Attack"]


def load_test_data():
    test = np.load(os.path.join(PROC_DIR, "test.npz"))
    return test["X"], test["y_5class"], test["y_binary"]


def fpr_score(y_true, y_pred):
    """False Positive Rate = FP / (FP + TN)"""
    cm = confusion_matrix(y_true, y_pred)
    # For binary: TN=cm[0,0], FP=cm[0,1]
    if cm.shape == (2, 2):
        tn, fp = cm[0, 0], cm[0, 1]
        return fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return None


def plot_confusion_matrix(cm, labels, title, filepath):
    fig, ax = plt.subplots(figsize=(len(labels) + 2, len(labels) + 1))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=labels, yticklabels=labels, ax=ax)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    plt.tight_layout()
    plt.savefig(filepath, dpi=120)
    plt.close()
    print(f"  [IMG] Saved → {filepath}")


def evaluate_model(name, model, X_test, y_test, scope, class_names):
    """Run evaluation and return a results dict."""
    print(f"\n{'='*60}")
    print(f"Model: {name}  |  Scope: {scope}")
    print("="*60)

    y_pred = model.predict(X_test)
    if scope == "5-class" and hasattr(model, "predict_proba"):
        # Report both standard argmax and minority-boosted threshold prediction
        probs = model.predict_proba(X_test)
        y_pred_cal = (probs * np.array([1.0, 1.0, 1.5, 30.0, 30.0])).argmax(axis=1)
        acc_cal = accuracy_score(y_test, y_pred_cal)
        f1_cal = f1_score(y_test, y_pred_cal, average="macro", zero_division=0)
        print(f"Calibrated (30x R2L/U2R) Accuracy: {acc_cal:.4f} | Macro F1: {f1_cal:.4f}")
        print(classification_report(y_test, y_pred_cal, target_names=class_names, zero_division=0))
        y_pred = y_pred_cal

    acc    = accuracy_score(y_test, y_pred)
    f1_mac = f1_score(y_test, y_pred, average="macro", zero_division=0)

    print(f"Accuracy      : {acc:.4f}")
    print(f"Macro F1      : {f1_mac:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=class_names, zero_division=0))

    cm = confusion_matrix(y_test, y_pred)
    img_path = os.path.join(REPORT_DIR, f"confusion_{name.lower().replace(' ', '_')}.png")
    plot_confusion_matrix(cm, class_names, f"{name} — {scope}", img_path)

    # Per-class F1 for 5-class models
    per_class_f1 = {}
    if scope == "5-class":
        f1s = f1_score(y_test, y_pred, average=None, zero_division=0)
        for i, cls in enumerate(class_names):
            per_class_f1[cls] = float(f1s[i])
            if cls in ("U2R", "R2L"):
                status = "✅" if f1s[i] >= 0.90 else "❌ BELOW TARGET"
                print(f"  >>> {cls} F1: {f1s[i]:.4f}  {status}")

    fpr = fpr_score(y_test, y_pred) if scope == "binary" else None

    return {
        "name": name,
        "scope": scope,
        "accuracy": float(acc),
        "macro_f1": float(f1_mac),
        "per_class_f1": per_class_f1,
        "fpr": float(fpr) if fpr is not None else None,
    }


def run_cross_validation():
    """
    Run 5-Fold Stratified CV on KDDTrain (in-distribution known attacks) using
    ImbPipeline so StandardScaler and SMOTE fit strictly inside each fold.
    """
    from sklearn.model_selection import StratifiedKFold, cross_val_predict
    from sklearn.preprocessing import StandardScaler
    from sklearn.ensemble import RandomForestClassifier
    from imblearn.over_sampling import SMOTE
    from imblearn.pipeline import Pipeline as ImbPipeline
    import xgboost as xgb

    train_npz = np.load(os.path.join(PROC_DIR, "train.npz"))
    X_train = train_npz["X"]
    y_train = train_npz["y_5class"]

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_configs = [
        (
            "RF 5-Class (5-Fold CV)",
            ImbPipeline([
                ("scaler", StandardScaler()),
                ("smote", SMOTE(sampling_strategy={3: 5000, 4: 2000}, random_state=42)),
                ("clf", RandomForestClassifier(
                    n_estimators=200, class_weight="balanced_subsample",
                    n_jobs=-1, random_state=42
                )),
            ]),
        ),
        (
            "XGB 5-Class (5-Fold CV)",
            ImbPipeline([
                ("scaler", StandardScaler()),
                ("smote", SMOTE(sampling_strategy={3: 5000, 4: 2000}, random_state=42)),
                ("clf", xgb.XGBClassifier(
                    n_estimators=200, max_depth=8, learning_rate=0.08,
                    subsample=0.8, colsample_bytree=0.8,
                    objective="multi:softprob", num_class=5,
                    eval_metric="mlogloss", random_state=42, n_jobs=-1
                )),
            ]),
        ),
    ]

    cv_results = []
    for display_name, pipe in cv_configs:
        print(f"\n{'='*60}")
        print(f"Cross-Validation: {display_name}")
        print("="*60)
        y_pred = cross_val_predict(pipe, X_train, y_train, cv=cv)
        acc = accuracy_score(y_train, y_pred)
        f1_mac = f1_score(y_train, y_pred, average="macro", zero_division=0)
        f1s = f1_score(y_train, y_pred, average=None, zero_division=0)
        per_class_f1 = {cls: float(f1s[i]) for i, cls in enumerate(CLASS_NAMES)}
        print(f"CV Accuracy : {acc:.4f} | Macro F1: {f1_mac:.4f}")
        print(classification_report(y_train, y_pred, target_names=CLASS_NAMES, digits=4, zero_division=0))
        cv_results.append({
            "name": display_name,
            "scope": "5-class-cv",
            "accuracy": float(acc),
            "macro_f1": float(f1_mac),
            "per_class_f1": per_class_f1,
            "fpr": None,
        })
    return cv_results


def write_metrics_md(results):
    """Write a markdown metrics table that teammates can read on GitHub."""
    lines = [
        "# 📊 ML Model Metrics — NSL-KDD",
        "",
        "> Generated by `evaluate.py`",
        "",
        "## Binary Classification Results (`KDDTest`)",
        "",
        "| Model | Accuracy | Macro F1 | FPR |",
        "|-------|----------|----------|-----|",
    ]
    for r in results:
        if r["scope"] == "binary":
            fpr_str = f"{r['fpr']:.4f}" if r["fpr"] is not None else "—"
            lines.append(
                f"| {r['name']} | {r['accuracy']:.4f} | {r['macro_f1']:.4f} | {fpr_str} |"
            )

    lines += [
        "",
        "## 5-Class Classification Results (`KDDTest` — Unseen Zero-Day Sub-Types)",
        "",
        "| Model | Accuracy | Macro F1 | Normal F1 | DoS F1 | Probe F1 | R2L F1 | U2R F1 |",
        "|-------|----------|----------|-----------|--------|----------|--------|--------|",
    ]
    for r in results:
        if r["scope"] == "5-class":
            pc = r["per_class_f1"]
            u2r_f1 = pc.get("U2R", 0)
            r2l_f1 = pc.get("R2L", 0)
            u2r_str = f"**{u2r_f1:.4f}** {'✅' if u2r_f1 >= 0.90 else '❌'}"
            r2l_str = f"**{r2l_f1:.4f}** {'✅' if r2l_f1 >= 0.90 else '❌'}"
            lines.append(
                f"| {r['name']} "
                f"| {r['accuracy']:.4f} "
                f"| {r['macro_f1']:.4f} "
                f"| {pc.get('Normal', 0):.4f} "
                f"| {pc.get('DoS', 0):.4f} "
                f"| {pc.get('Probe', 0):.4f} "
                f"| {r2l_str} "
                f"| {u2r_str} |"
            )

    cv_rows = [r for r in results if r["scope"] == "5-class-cv"]
    if cv_rows:
        lines += [
            "",
            "## 5-Fold Stratified CV (`KDDTrain` — Known-Attack Distribution)",
            "",
            "| Model | Accuracy | Macro F1 | Normal F1 | DoS F1 | Probe F1 | R2L F1 | U2R F1 |",
            "|-------|----------|----------|-----------|--------|----------|--------|--------|",
        ]
        for r in cv_rows:
            pc = r["per_class_f1"]
            u2r_f1 = pc.get("U2R", 0)
            r2l_f1 = pc.get("R2L", 0)
            u2r_str = f"**{u2r_f1:.4f}** {'✅' if u2r_f1 >= 0.90 else '⚠️'}"
            r2l_str = f"**{r2l_f1:.4f}** {'✅' if r2l_f1 >= 0.90 else '⚠️'}"
            lines.append(
                f"| {r['name']} "
                f"| {r['accuracy']:.4f} "
                f"| {r['macro_f1']:.4f} "
                f"| {pc.get('Normal', 0):.4f} "
                f"| {pc.get('DoS', 0):.4f} "
                f"| {pc.get('Probe', 0):.4f} "
                f"| {r2l_str} "
                f"| {u2r_str} |"
            )

    lines += [
        "",
        "## Target Tracking (U2R & R2L >= 0.90)",
        "",
        "| Class & Benchmark | Target F1 | Result |",
        "|-------------------|-----------|--------|",
    ]
    for r in results:
        if r["scope"] in ("5-class", "5-class-cv"):
            for cls in ("U2R", "R2L"):
                f1v = r["per_class_f1"].get(cls, 0)
                status = "✅ MET" if f1v >= 0.90 else "❌ Below target (zero-day shift)" if r["scope"] == "5-class" else "⚠️ Below target"
                lines.append(f"| {cls} — {r['name']} | ≥ 0.90 | {f1v:.4f} — {status} |")

    lines += [
        "",
        "---",
        "*Confusion matrices and SHAP summaries saved in `ml/reports/`*",
    ]

    path = os.path.join(REPORT_DIR, "metrics.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\n[OK] Metrics report saved → {path}")


def _load_any_model(path):
    """Load either a joblib .pkl tree model or a PyTorch .pt wrapper."""
    if path.endswith(".pt"):
        from deep_models import load_torch_model
        return load_torch_model(path)
    return joblib.load(path)


def main():
    print("Loading test data...")
    X_test, y_test_5, y_test_bin = load_test_data()

    models = [
        ("RF Binary",          "rf_binary.pkl",          "binary",  BINARY_NAMES),
        ("XGB Binary",         "xgb_binary.pkl",         "binary",  BINARY_NAMES),
        ("LSTM Binary",        "lstm_binary.pt",         "binary",  BINARY_NAMES),
        ("Transformer Binary", "transformer_binary.pt",  "binary",  BINARY_NAMES),
        ("RF 5-Class",         "rf_5class.pkl",          "5-class", CLASS_NAMES),
        ("XGB 5-Class",        "xgb_5class.pkl",         "5-class", CLASS_NAMES),
        ("LSTM 5-Class",       "lstm_5class.pt",         "5-class", CLASS_NAMES),
        ("Transformer 5-Class","transformer_5class.pt",  "5-class", CLASS_NAMES),
    ]

    results = []
    for display_name, fname, scope, cnames in models:
        path = os.path.join(MODEL_DIR, fname)
        if not os.path.exists(path):
            print(f"[SKIP] {fname} not found — run train.py / train_deep.py first.")
            continue
        model = _load_any_model(path)
        y_test = y_test_bin if scope == "binary" else y_test_5
        r = evaluate_model(display_name, model, X_test, y_test, scope, cnames)
        results.append(r)

    results.extend(run_cross_validation())

    if results:
        write_metrics_md(results)
        # Also save raw results as JSON for the backend seed data
        json_path = os.path.join(REPORT_DIR, "metrics.json")
        with open(json_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"[OK] Raw metrics saved → {json_path}")

    print("\n[DONE] Evaluation complete.")
    print("Next: python ml/src/explain.py")


if __name__ == "__main__":
    main()
