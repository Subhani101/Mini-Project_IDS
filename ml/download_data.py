"""
download_data.py — Fetch NSL-KDD dataset files from the UNB mirror.

Usage:
    python ml/download_data.py

Downloads KDDTrain+.txt and KDDTest+.txt into ml/data/raw/.
Never commit these files (they are gitignored).
"""

import os
import urllib.request

DATA_DIR = os.path.join(os.path.dirname(__file__), "data", "raw")

FILES = {
    "KDDTrain+.txt": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+.txt",
    "KDDTest+.txt":  "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest+.txt",
    "KDDTrain+_20Percent.txt": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain+_20Percent.txt",
    "KDDTest-21.txt": "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest-21.txt",
}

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


def download():
    os.makedirs(DATA_DIR, exist_ok=True)
    for filename, url in FILES.items():
        dest = os.path.join(DATA_DIR, filename)
        if os.path.exists(dest):
            print(f"[SKIP] {filename} already exists.")
            continue
        print(f"[DOWN] Downloading {filename} ...")
        try:
            urllib.request.urlretrieve(url, dest)
            print(f"[OK]   Saved to {dest}")
        except Exception as e:
            print(f"[ERR]  Failed to download {filename}: {e}")
            print(f"       Manual download: {url}")
    print("\nDone. Files are in ml/data/raw/ (gitignored — never commit these).")
    print("Column order reference saved to ml/data/COLUMNS.txt")
    with open(os.path.join(DATA_DIR, "COLUMNS.txt"), "w") as f:
        f.write("\n".join(COLUMNS))


if __name__ == "__main__":
    download()
