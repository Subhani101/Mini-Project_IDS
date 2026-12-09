"""
preprocess.py — NSL-KDD preprocessing pipeline for NIDS project.

Steps:
  1. Load KDDTrain+ and KDDTest+
  2. Map ~40 attack labels → 5 classes (Normal/DoS/Probe/R2L/U2R)
  3. One-hot encode categorical features (protocol_type, service, flag)
  4. Scale numeric features (fit on train only)
  5. Create binary labels (0=Normal, 1=Attack)
  6. Apply SMOTE on training set to handle U2R/R2L imbalance
  7. Save processed arrays to ml/data/processed/

Usage:
    python ml/src/preprocess.py
"""


import importlib.util
import os
import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import StandardScaler

# Try importing SMOTE globally to avoid missing import warning
try:
    from imblearn.over_sampling import SMOTE
except ImportError:
    SMOTE = None

# ─── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR    = os.path.dirname(BASE_DIR)
RAW_DIR     = os.path.join(BASE_DIR, "data", "raw")
PROC_DIR    = os.path.join(BASE_DIR, "data", "processed")
MODELS_DIR  = os.path.join(BASE_DIR, "models")
ARCHIVE_TRAIN = os.path.join(REPO_DIR, "archive", "KDDTrain.parquet")
ARCHIVE_TEST  = os.path.join(REPO_DIR, "archive", "KDDTest.parquet")
os.makedirs(PROC_DIR, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)

# ─── Column names (41 features + label + difficulty) ──────────────────────────
COLUMNS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty_level"
]

CATEGORICAL_COLS = ["protocol_type", "service", "flag"]

# ─── Attack label → 5-class mapping ──────────────────────────────────────────
ATTACK_MAP = {
    "normal": "Normal",
    # DoS
    "back": "DoS", "land": "DoS", "neptune": "DoS", "pod": "DoS",
    "smurf": "DoS", "teardrop": "DoS", "mailbomb": "DoS",
    "processtable": "DoS", "udpstorm": "DoS", "apache2": "DoS", "worm": "DoS",
    # Probe
    "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "satan": "Probe", "mscan": "Probe", "saint": "Probe",
    # R2L
    "ftp_write": "R2L", "guess_passwd": "R2L", "imap": "R2L",
    "multihop": "R2L", "phf": "R2L", "spy": "R2L",
    "warezclient": "R2L", "warezmaster": "R2L", "snmpgetattack": "R2L",
    "named": "R2L", "xlock": "R2L", "xsnoop": "R2L", "sendmail": "R2L",
    "httptunnel": "R2L", "snmpguess": "R2L", "rusersd": "R2L",
    "rsh": "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "rootkit": "U2R", "sqlattack": "U2R", "ps": "U2R",
    "xterm": "U2R", "xterm_u2r": "U2R", "httptunnel_u2r": "U2R",
}

CLASS_ORDER = ["Normal", "DoS", "Probe", "R2L", "U2R"]
CLASS_TO_INT = {c: i for i, c in enumerate(CLASS_ORDER)}


def load_raw(filepath):
    """Load a NSL-KDD .txt file (comma-separated, no header)."""
    df = pd.read_csv(filepath, header=None, names=COLUMNS)
    return df


def map_labels(df):
    """Map raw attack strings to 5-class labels; unknown → 'Other' (dropped)."""
    df = df.copy()
    df["label_raw"] = df["label"].str.strip().str.lower()
    df["class5"] = df["label_raw"].map(ATTACK_MAP)
    unknown = df["class5"].isna()
    if unknown.sum() > 0:
        print(f"  [WARN] {unknown.sum()} rows with unknown labels dropped: "
              f"{df.loc[unknown, 'label_raw'].unique()}")
        df = df[~unknown].copy()
    df["label_binary"] = (df["class5"] != "Normal").astype(int)
    df["label_int"]    = df["class5"].map(CLASS_TO_INT)
    return df


def _load_loader_module():
    """Load ml/loadunderscoredata.py cleanly by file path without sys.path hacks."""
    loader_path = os.path.join(BASE_DIR, "loadunderscoredata.py")
    spec = importlib.util.spec_from_file_location("loadunderscoredata", loader_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {loader_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def encode_and_scale(df_train, df_test):
    """
    One-hot encode categorical cols, scale numerics.
    Scaler fitted on TRAIN only — no data leakage.
    Returns (X_train, X_test, feature_names, scaler).
    """
    loader = _load_loader_module()
    # Select only the original 41 feature columns (drop label cols added by map_labels)
    feature_cols = COLUMNS[:-2]  # first 41 columns: drop 'label' and 'difficulty_level'
    X_train_feat = loader.add_engineered_features(df_train[feature_cols])
    X_test_feat = loader.add_engineered_features(df_test[feature_cols])

    X_train_df = pd.get_dummies(X_train_feat, columns=CATEGORICAL_COLS, dtype=np.float32)
    X_test_df = pd.get_dummies(X_test_feat, columns=CATEGORICAL_COLS, dtype=np.float32)

    # Align columns (test may have fewer service/flag values than train)
    X_train_df, X_test_df = X_train_df.align(X_test_df, join="left", axis=1, fill_value=0)

    feature_names = list(X_train_df.columns)

    # Scale
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train_df.to_numpy(dtype=np.float32))
    X_test = scaler.transform(X_test_df.to_numpy(dtype=np.float32))

    return X_train, X_test, feature_names, scaler



def apply_smote(X_train, y_train, target_per_class=None, random_state=42):
    """
    Apply SMOTE to training set only.
    target_per_class: dict mapping int class -> target sample count (defaults to boosting R2L=10000, U2R=5000).
    Returns resampled (X_res, y_res).
    """
    if SMOTE is None:
        print("  [WARN] imbalanced-learn not installed. Skipping SMOTE.")
        print("         Run: pip install imbalanced-learn")
        return X_train, y_train

    counts = pd.Series(y_train).value_counts()
    print(f"  Class distribution before SMOTE:\n{counts.to_string()}")

    if target_per_class is None:
        target_per_class = {3: 10000, 4: 5000}

    # Build sampling_strategy: only oversample classes currently below target
    sampling_strategy = {}
    for cls_int, target in target_per_class.items():
        current_count = int((y_train == cls_int).sum())
        if 0 < current_count < target:
            sampling_strategy[cls_int] = target

    if not sampling_strategy:
        print("  [INFO] All classes already above target. Skipping SMOTE.")
        return X_train, y_train

    # k_neighbors must be < smallest minority class count
    min_count = min(int((y_train == c).sum()) for c in sampling_strategy)
    k = max(1, min(5, min_count - 1))

    sm = SMOTE(sampling_strategy=sampling_strategy, k_neighbors=k, random_state=random_state)
    X_res, y_res = sm.fit_resample(X_train, y_train)

    after = pd.Series(y_res).value_counts().sort_index()
    print(f"  Class distribution after SMOTE:\n{after.to_string()}")
    return X_res, y_res


def save_processed(X_train, X_test, y_train_5, y_test_5,
                   y_train_bin, y_test_bin, X_train_smote, y_train_smote,
                   feature_names, scaler):
    """Save all arrays and artefacts to ml/data/processed/ and ml/models/."""
    np.savez_compressed(
        os.path.join(PROC_DIR, "train.npz"),
        X=X_train, y_5class=y_train_5, y_binary=y_train_bin
    )
    np.savez_compressed(
        os.path.join(PROC_DIR, "test.npz"),
        X=X_test, y_5class=y_test_5, y_binary=y_test_bin
    )
    np.savez_compressed(
        os.path.join(PROC_DIR, "train_smote.npz"),
        X=X_train_smote, y_5class=y_train_smote
    )
    # Feature names
    with open(os.path.join(PROC_DIR, "feature_names.txt"), "w") as f:
        f.write("\n".join(feature_names))
    # Scaler
    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.pkl"))
    print(f"\n[OK] Saved processed data to {PROC_DIR}")
    print(f"[OK] Saved scaler to {MODELS_DIR}/scaler.pkl")
    print(f"     X_train shape : {X_train.shape}")
    print(f"     X_test  shape : {X_test.shape}")
    print(f"     X_smote shape : {X_train_smote.shape}")


def print_class_distribution(df, split_name):
    print(f"\n[{split_name}] Class distribution:")
    counts = df["class5"].value_counts()
    for cls in CLASS_ORDER:
        n = counts.get(cls, 0)
        print(f"  {cls:8s}: {n:6d}")
    print(f"  {'TOTAL':8s}: {len(df):6d}")


def load_from_parquet():
    """Load and align NSL-KDD parquet datasets using ml/loadunderscoredata.py."""
    loader = _load_loader_module()

    X_train_df, X_test_df, y_train_str, y_test_str, scaler = loader.load_and_align_datasets(
        ARCHIVE_TRAIN, ARCHIVE_TEST
    )
    feature_names = list(X_train_df.columns)
    X_train = X_train_df.to_numpy(dtype=np.float32)
    X_test = X_test_df.to_numpy(dtype=np.float32)

    y_train_5 = y_train_str.map(CLASS_TO_INT).to_numpy(dtype=np.int64)
    y_test_5 = y_test_str.map(CLASS_TO_INT).to_numpy(dtype=np.int64)
    y_train_bin = (y_train_str != "Normal").to_numpy(dtype=np.int64)
    y_test_bin = (y_test_str != "Normal").to_numpy(dtype=np.int64)

    return X_train, X_test, y_train_5, y_test_5, y_train_bin, y_test_bin, feature_names, scaler


def main():
    train_path = os.path.join(RAW_DIR, "KDDTrain+.txt")
    test_path  = os.path.join(RAW_DIR, "KDDTest+.txt")

    if os.path.exists(ARCHIVE_TRAIN) and os.path.exists(ARCHIVE_TEST):
        print("Loading & aligning parquet datasets via loadunderscoredata.py...")
        (X_train, X_test, y_train_5, y_test_5,
         y_train_bin, y_test_bin, feature_names, scaler) = load_from_parquet()
        for split_name, y_vec in [("TRAIN", y_train_5), ("TEST ", y_test_5)]:
            print(f"\n[{split_name}] Class distribution:")
            for idx, cls in enumerate(CLASS_ORDER):
                print(f"  {cls:8s}: {int(np.sum(y_vec == idx)):6d}")
            print(f"  {'TOTAL':8s}: {len(y_vec):6d}")
    elif os.path.exists(train_path) and os.path.exists(test_path):
        print("Loading raw .txt data...")
        df_train = load_raw(train_path)
        df_test  = load_raw(test_path)

        print("Mapping labels to 5 classes...")
        df_train = map_labels(df_train)
        df_test  = map_labels(df_test)

        print_class_distribution(df_train, "TRAIN")
        print_class_distribution(df_test,  "TEST ")

        print("\nEncoding and scaling features...")
        X_train, X_test, feature_names, scaler = encode_and_scale(df_train, df_test)

        y_train_5   = df_train["label_int"].to_numpy(dtype=np.int64)
        y_test_5    = df_test["label_int"].to_numpy(dtype=np.int64)
        y_train_bin = df_train["label_binary"].to_numpy(dtype=np.int64)
        y_test_bin  = df_test["label_binary"].to_numpy(dtype=np.int64)
    else:
        print("[ERR] Neither archive/*.parquet nor ml/data/raw/KDDTrain+.txt found.")
        print("      Run: python ml/download_data.py")
        return

    print("\nApplying SMOTE (R2L -> 10,000, U2R -> 5,000)...")
    X_train_smote, y_train_smote = apply_smote(X_train, y_train_5, target_per_class={3: 10000, 4: 5000})

    save_processed(X_train, X_test, y_train_5, y_test_5,
                   y_train_bin, y_test_bin, X_train_smote, y_train_smote,
                   feature_names, scaler)
    print("\n[DONE] Preprocessing complete. Next: python ml/src/train.py")


if __name__ == "__main__":
    main()
