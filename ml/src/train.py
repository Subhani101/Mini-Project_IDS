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
    try:
        import xgboost as xgb
    except ImportError:
        raise ImportError("xgboost is not installed. Please install it with 'pip install xgboost'.")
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
        random_state=42,
        n_jobs=-1,
        verbosity=1,
    )
    model.fit(X_train, y_train, eval_set=[(X_train, y_train)], verbose=50)
    path = os.path.join(MODEL_DIR, "xgb_binary.pkl")
    joblib.dump(model, path)
    print(f"[OK] Saved → {path}")
    return model


def train_xgb_5class(X_smote, y_smote):
    import xgboost as xgb
    print("\n[XGB] Training 5-class classifier (SMOTE data)...")
    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.08,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        num_class=len(CLASS_NAMES),
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
        verbosity=1,
    )
    model.fit(
        X_smote, y_smote,
        eval_set=[(X_smote, y_smote)],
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

    # ── 5-class models (both trained on SMOTE-balanced + engineered features) ─
    rf_5  = train_rf_5class(X_smote, y_smote)
    xgb_5 = train_xgb_5class(X_smote, y_smote)

    print("\n" + "="*60)
    print("All models trained and saved to ml/models/")
    print("  rf_binary.pkl   rf_5class.pkl")
    print("  xgb_binary.pkl  xgb_5class.pkl")
    print("Next: python ml/src/evaluate.py")


if __name__ == "__main__":
    main()
