"""Runtime configuration for the NIDS Flask backend."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent
MOCK_DATA_DIR = REPO_ROOT / "frontend" / "js" / "mock"
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("NIDS_DB_PATH", str(DATA_DIR / "nids.db")))
SECRET_KEY = os.environ.get("NIDS_SECRET_KEY", "nids-dev-secret-change-in-production")
SESSION_TTL_SECONDS = int(os.environ.get("NIDS_SESSION_TTL_SECONDS", 30 * 60))
DEV_OTP_CODE = os.environ.get("NIDS_DEV_OTP_CODE", "123456")

DEFAULT_MONITOR_SETTINGS = {
    "interface": "",  # Empty = auto-detect active Wi-Fi / Ethernet interface
    "interface_ip": "",
    "mode": "live",  # "live" | "pcap" | "simulation"
    "pcap_file": "",
    "placement": "mirror",  # "mirror" | "server" | "single_host"
    "thresholds": {
        "new_connections_10s": 20,
        "distinct_ports_10s": 10,
        "incomplete_ratio": 0.70,
        "baseline_multiple": 4.0,
        "repeat_windows": 2,
    },
    "baseline": {
        "status": "Not learned",  # "Not learned" | "Learning" | "Ready"
        "learning_minutes": 5,
        "started_at": None,
        "normal_connections_10s": 3,
        "normal_bytes_per_sec": 12500,
    },
    "retention": {
        "flow_days": 7,
        "alert_days": 30,
    },
}

DEFAULT_KNOWN_HOSTS = [
    {
        "id": "HOST-01",
        "label": "Test Source (System A)",
        "ip": "192.168.1.10",
        "role": "Other",
        "allowed_ports": "80, 443",
        "is_monitor": False,
    },
    {
        "id": "HOST-02",
        "label": "Web Server (System B)",
        "ip": "192.168.1.20",
        "role": "Web server",
        "allowed_ports": "80, 443, 22",
        "is_monitor": False,
    },
    {
        "id": "HOST-03",
        "label": "Normal User (System C)",
        "ip": "192.168.1.30",
        "role": "Normal user",
        "allowed_ports": "80, 443, 53",
        "is_monitor": False,
    },
    {
        "id": "HOST-04",
        "label": "Monitor Node (System D)",
        "ip": "192.168.1.40",
        "role": "Monitor",
        "allowed_ports": "5000",
        "is_monitor": True,
    },
]
