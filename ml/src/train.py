"""
train.py — Train Random Forest and XGBoost on NSL-KDD (binary + 5-class).

Loads preprocessed data from ml/data/processed/ and saves trained model files
to ml/data/models/. Run preprocess.py first.

Usage:
    python ml/src/train.py
"""

import os
import numpy as np
import joblib

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(__file__))
PROC_DIR   = os.path.join(BASE_DIR, "data", "processed")
MODEL_DIR  = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)

CLASS_NAMES = ["Normal", "DoS", "Probe", "R2L", "U2R"]


def load_data():
    train       = np.load(os.path.join(PROC_DIR, "train.npz"))
    test        = np.load(os.path.join(PROC_DIR, "test.npz"))
    train_smote = np.load(os.path.join(PROC_DIR, "train_smote.npz"))

    return (
        train["X"],       train["y_5class"], train["y_binary"],
        test["X"],        test["y_5class"],  test["y_binary"],
        train_smote["X"], train_smote["y_5class"],
    )


# ─── Random Forest ────────────────────────────────────────────────────────────

def train_rf_binary(X_train, y_train):
    from sklearn.ensemble import RandomForestClassifier
    print("\n[RF] Training binary classifier...")
    model = RandomForestClassifier(
        n_estimators=200,
        max_depth=None,
        min_samples_leaf=1,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
        verbose=1,
    )
    model.fit(X_train, y_train)
    path = os.path.join(MODEL_DIR, "rf_binary.pkl")
    joblib.dump(model, path)
    print(f"[OK] Saved → {path}")
    return model


def train_rf_5class(X_smote, y_smote):
    from sklearn.ensemble import RandomForestClassifier
    print("\n[RF] Training 5-class classifier (SMOTE data)...")
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=1,
        class_weight="balanced_subsample",
        n_jobs=-1,
        random_state=42,
        verbose=1,
    )
    model.fit(X_smote, y_smote)
    path = os.path.join(MODEL_DIR, "rf_5class.pkl")
    joblib.dump(model, path)
    print(f"[OK] Saved → {path}")
    return model


# ─── XGBoost ──────────────────────────────────────────────────────────────────

def train_xgb_binary(X_train, y_train):
    import xgboost as xgb
    print("\n[XGB] Training binary classifier...")
    # scale_pos_weight = #negative / #positive
    neg = int((y_train == 0).sum())
    pos = int((y_train == 1).sum())
    spw = neg / pos if pos > 0 else 1.0
    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        scale_pos_weight=spw,
        eval_metric="logloss",
        use_label_encoder=False,
        random_state=42,
        n_jobs=-1,
        verbosity=1,
    )
    model.fit(X_train, y_train, eval_set=[(X_train, y_train)], verbose=50)
    path = os.path.join(MODEL_DIR, "xgb_binary.pkl")
    joblib.dump(model, path)
    print(f"[OK] Saved → {path}")
    return model


def train_xgb_5class(X_train, y_train):
    import xgboost as xgb
    from sklearn.utils import compute_sample_weight
    print("\n[XGB] Training 5-class classifier...")
    sample_weight = compute_sample_weight("balanced", y_train)
    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        objective="multi:softmax",
        num_class=len(CLASS_NAMES),
        eval_metric="mlogloss",
        use_label_encoder=False,
        random_state=42,
        n_jobs=-1,
        verbosity=1,
    )
    model.fit(
        X_train, y_train,
        sample_weight=sample_weight,
        eval_set=[(X_train, y_train)],
        verbose=50,
    )
    path = os.path.join(MODEL_DIR, "xgb_5class.pkl")
    joblib.dump(model, path)
    print(f"[OK] Saved → {path}")
    return model


def main():
    print("Loading processed data...")
    (X_train, y_train_5, y_train_bin,
     X_test,  y_test_5,  y_test_bin,
     X_smote, y_smote) = load_data()

    print(f"  Train : {X_train.shape}  |  Test: {X_test.shape}")
    print(f"  SMOTE : {X_smote.shape}")

    # ── Binary models (use original train, not SMOTE) ─────────────────────────
    rf_bin  = train_rf_binary(X_train, y_train_bin)
    xgb_bin = train_xgb_binary(X_train, y_train_bin)

    # ── 5-class models ────────────────────────────────────────────────────────
    # RF → SMOTE-augmented data; XGB → original + sample_weight
    rf_5  = train_rf_5class(X_smote, y_smote)
    xgb_5 = train_xgb_5class(X_train, y_train_5)

    print("\n" + "="*60)
    print("All models trained and saved to ml/models/")
    print("  rf_binary.pkl   rf_5class.pkl")
    print("  xgb_binary.pkl  xgb_5class.pkl")
    print("Next: python ml/src/evaluate.py")


if __name__ == "__main__":
    main()
