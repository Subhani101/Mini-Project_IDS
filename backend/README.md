# NIDS Priority & Alerts Backend

Real-traffic Flask + SQLite backend for **NIDS — Network Intrusion Detection and Traffic Analysis**.

## Architecture

- `app.py` — Flask application (`127.0.0.1:5000`, `/api/v1/*`, CORS enabled)
- `schema.sql` & `db.py` — SQLite schema (`alerts`, `settings`, `monitor_state`)
- `features.py` — 41 NSL-KDD feature extractor from live packet-header flows
- `detector.py` — `Detector` interface loading real model artifacts only from `backend/models/` (reports `no_detector_loaded` if none is present; zero fabricated predictions)
- `priority.py` — Priority & decision layer (`priority_score = severity_weight * confidence`, `Normal = ALLOW`, `High >= 0.60`, `Medium >= 0.30`, `Low < 0.30`; OD-6 proposals)
- `monitor_service.py` — Background Scapy/Npcap packet-header capture, live OS interface detection, and scope reporting (`local_host_only` vs `network_visible`)

## Running the Backend & Frontend

> **Administrator required for live packet capture:** On Windows, Npcap requires running PowerShell as **Administrator** to capture packets on `Wi-Fi` / `Ethernet`.

1. **Start the Flask API on port `5000`:**
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe app.py
   ```
   Verify health at `http://127.0.0.1:5000/api/v1/health`.

2. **Start the Frontend static server on port `8000`:**
   ```powershell
   cd frontend
   ..\backend\.venv\Scripts\python.exe -m http.server 8000
   ```
   [frontend/js/config.js](../frontend/js/config.js) points to `API_BASE_URL: 'http://127.0.0.1:5000/api/v1'` with `USE_MOCK: false`.

3. **Run tests:**
   ```powershell
   cd backend
   .\.venv\Scripts\pytest.exe -q
   ```
