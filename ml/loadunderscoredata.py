"""
loadunderscoredata.py — Load, map labels, engineer features, one-hot encode, align, and scale NSL-KDD datasets.
"""

import os
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARCHIVE_DIR = os.path.join(BASE_DIR, "archive")
TRAIN_PATH = os.path.join(ARCHIVE_DIR, "KDDTrain.parquet")
TEST_PATH = os.path.join(ARCHIVE_DIR, "KDDTest.parquet")

ATTACK_MAP = {
    "normal": "Normal",
    # DoS (11)
    "apache2": "DoS", "back": "DoS", "land": "DoS", "mailbomb": "DoS",
    "neptune": "DoS", "pod": "DoS", "processtable": "DoS", "smurf": "DoS",
    "teardrop": "DoS", "udpstorm": "DoS", "worm": "DoS",
    # Probe (6)
    "ipsweep": "Probe", "mscan": "Probe", "nmap": "Probe",
    "portsweep": "Probe", "saint": "Probe", "satan": "Probe",
    # R2L (15)
    "ftp_write": "R2L", "guess_passwd": "R2L", "httptunnel": "R2L",
    "imap": "R2L", "multihop": "R2L", "named": "R2L", "phf": "R2L",
    "sendmail": "R2L", "snmpgetattack": "R2L", "snmpguess": "R2L",
    "spy": "R2L", "warezclient": "R2L", "warezmaster": "R2L",
    "xlock": "R2L", "xsnoop": "R2L",
    # U2R (7)
    "buffer_overflow": "U2R", "loadmodule": "U2R", "perl": "U2R",
    "ps": "U2R", "rootkit": "U2R", "sqlattack": "U2R", "xterm": "U2R",
}

CAT_COLS = ["protocol_type", "service", "flag"]
TARGET_COL = "category"
LEAK_COLS = ["class", "classnum", "difficulty", TARGET_COL]
LOG_CANDIDATES = [
    "duration", "src_bytes", "dst_bytes", "hot",
    "num_compromised", "num_root", "count", "dst_host_count",
]


def add_engineered_features(df: pd.DataFrame) -> pd.DataFrame:
    """Add log-scaled count/byte transforms and R2L/U2R domain risk indicators."""
    out = df.copy()
    for col in LOG_CANDIDATES:
        if col in out.columns:
            out[f"log_{col}"] = np.log1p(out[col].astype(np.float64).clip(lower=0)).astype(np.float32)

    if "log_src_bytes" in out.columns and "log_dst_bytes" in out.columns:
        out["byte_ratio"] = (out["log_src_bytes"] / (out["log_dst_bytes"] + 1.0)).astype(np.float32)

    priv_cols = ["root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells", "num_access_files"]
    out["priv_ops"] = sum(
        (out[c].astype(np.float32) for c in priv_cols if c in out.columns),
        start=np.zeros(len(out), dtype=np.float32),
    )

    login_cols = ["num_failed_logins", "is_guest_login", "hot"]
    out["login_risk"] = sum(
        (out[c].astype(np.float32) for c in login_cols if c in out.columns),
        start=np.zeros(len(out), dtype=np.float32),
    )
    return out


def _read_parquet(path: str) -> pd.DataFrame:
    """Read a parquet file using pyarrow (with fastparquet fallback and clear error message)."""
    for engine in ("pyarrow", "fastparquet"):
        try:
            return pd.read_parquet(path, engine=engine)
        except ImportError:
            continue
    raise ImportError(
        "No parquet engine found (tried 'pyarrow' and 'fastparquet'). "
        "Install one with: pip install pyarrow"
    )


def load_and_align_datasets(
    train_path: str = TRAIN_PATH,
    test_path: str = TEST_PATH,
    engineer_features: bool = True,
):
    """Load train/test parquet datasets, unify labels, align one-hot features, and scale."""
    train = _read_parquet(train_path)
    test = _read_parquet(test_path)

    # 1. Unified label mapping for both train and test (consistent casing: Normal/DoS/Probe/R2L/U2R)
    for name, df in [("train", train), ("test", test)]:
        raw_labels = df["class"].astype(str).str.strip().str.lower()
        df[TARGET_COL] = raw_labels.map(ATTACK_MAP)
        unmapped = df[TARGET_COL].isna().sum()
        if unmapped > 0:
            unknown_vals = raw_labels[df[TARGET_COL].isna()].unique().tolist()
            raise ValueError(f"Unmapped labels in {name}: {unknown_vals}")

    # 2. Split features and targets, dropping all label/difficulty leakage columns (including 'classnum')
    drop_train = [c for c in LEAK_COLS if c in train.columns]
    drop_test = [c for c in LEAK_COLS if c in test.columns]

    X_train = train.drop(columns=drop_train)
    y_train = train[TARGET_COL].copy()

    X_test = test.drop(columns=drop_test)
    y_test = test[TARGET_COL].copy()

    if engineer_features:
        X_train = add_engineered_features(X_train)
        X_test = add_engineered_features(X_test)

    # 3. One-hot encode categorical columns
    X_train_encoded = pd.get_dummies(X_train, columns=CAT_COLS, dtype=np.float32)
    X_test_encoded = pd.get_dummies(X_test, columns=CAT_COLS, dtype=np.float32)

    # 4. Align train and test feature columns in the exact same order
    X_train_encoded, X_test_encoded = X_train_encoded.align(
        X_test_encoded, join="left", axis=1, fill_value=0
    )

    assert X_train_encoded.columns.tolist() == X_test_encoded.columns.tolist(), (
        "Train and test feature columns are not aligned!"
    )

    # 5. Scale numeric + encoded features (fit on train only, then transform test)
    scaler = StandardScaler()
    X_train_scaled = pd.DataFrame(
        scaler.fit_transform(X_train_encoded),
        columns=X_train_encoded.columns,
        index=X_train_encoded.index,
    )
    X_test_scaled = pd.DataFrame(
        scaler.transform(X_test_encoded),
        columns=X_test_encoded.columns,
        index=X_test_encoded.index,
    )

    return X_train_scaled, X_test_scaled, y_train, y_test, scaler
if __name__ == "__main__":
    X_train_scaled, X_test_scaled, y_train, y_test, scaler = load_and_align_datasets()

    print("Train shape:", X_train_scaled.shape, "| Test shape:", X_test_scaled.shape)
    print("Columns match:", X_train_scaled.columns.tolist() == X_test_scaled.columns.tolist())
    print("Any NaN in train:", X_train_scaled.isna().any().any())
    print("Any NaN in test :", X_test_scaled.isna().any().any())
    print("Target classes match:", sorted(y_train.unique()) == sorted(y_test.unique()))
    print("\ny_train distribution:\n", y_train.value_counts())
    print("\ny_test distribution:\n", y_test.value_counts())

