# NIDS Backend (Flask + SQLite + Explainable Rule Engine)

Separate Python backend for **NIDS — Network Intrusion Detection and Traffic Analysis**.

## Features

- **Authentication & RBAC (`/api/v1/auth/*`):** HMAC-signed bearer tokens, 2-step OTP verification, session revocation, password reset tokens, and Admin vs Analyst guards.
- **Live Network Monitoring (`/api/v1/monitor/*`):**
  - Interface discovery (`GET /monitor/interfaces`) via `psutil` with safe fallback.
  - Three capture modes: `live` (header-only capture via Scapy/Npcap, never stores payloads), `pcap` (offline `.pcap` header replay), and `simulation` (safe lab A/B/C/D traffic generator).
  - Server-Sent Events stream (`GET /monitor/stream`) emitting `status`, `flows`, `alert`, and `heartbeat` events.
  - Explainable rule-based detection engine (`detection_engine.py`) with rolling 10 s windows, duplicate alert grouping (`times_seen`), separate `confidence` / `severity` / `priority` scores, and monitor-IP exclusion (System D is never reported as a suspicious source).
  - Normal traffic is counted and held in a rolling 100-flow buffer only — never saved as alerts.
- **Coverage, Settings & Safe Demo Scenarios (`/api/v1/monitor/coverage`, `/api/v1/monitor/settings`, `/api/v1/demo/*`).**
- **Full NIDS API (`/api/v1/alerts`, `/rules`, `/incidents`, `/analyse/file`, `/models`, `/sensors`, `/reports`, `/admin/*`, `/settings`).**

## Setup & Run (Live Npcap Capture)

> For real packet capture on Windows with Wireshark/Npcap, open **PowerShell as Administrator**.

### Quick Start (Starts Backend + Frontend Together)

```powershell
cd backend
.\start_all.ps1
```

### Manual Setup

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate

pip install -r requirements.txt
python check_capture.py
python app.py
```

The server listens on `http://127.0.0.1:5000` with API base `/api/v1`.

## Running Tests

```bash
cd backend
python -m unittest discover -s tests -v
```

## Frontend Connection

[frontend/js/config.js](../frontend/js/config.js) is configured for the Flask backend:

```js
USE_MOCK: false,
API_BASE_URL: 'http://127.0.0.1:5000/api/v1',
```

## Default Dev Accounts (seeded in SQLite on first run)

| Role | Email | Password | Dev OTP |
|---|---|---|---|
| Admin | `admin@campus.edu` | `admin2026` | `123456` |
| Analyst | `analyst01@campus.edu` | `nids2026` | `123456` |
