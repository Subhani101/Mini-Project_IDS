# NIDS Incident Management & Live Monitoring — Integration Guide

## 1. Architecture & Technology Stack
- **Frontend (`frontend/`):** Static HTML5, CSS3 + pre-built `tailwind.css`, and Vanilla JS (`window.NidsConfig`, `window.NidsApi`, `window.NidsAuth`), served on `http://localhost:8000`.
- **Backend (`backend/`):** Python 3 + **Flask** (`app.py`), **SQLite** (`backend/data/nids.db`) with versioned migrations (`backend/migrations/`), **Argon2id** (`argon2-cffi`), **pyotp** TOTP MFA, **Scapy** live packet capture (`monitor_service.py`), and **Server-Sent Events** (`/api/v1/monitor/stream`, `/api/v1/admin/events`).

## 2. Database Schema & Non-Destructive Migrations
- Base schema: `backend/schema.sql` (`alerts`, `settings`, `monitor_state`, `users`, `sessions`, `reset_tokens`).
- Non-destructive column extensions in `backend/db.py` (`_migrate_schema`) + versioned SQL in `backend/migrations/001_incident_management.sql` (`schema_migrations`):
  - `user_modification_history`, `incidents`, `incident_tasks`, `incident_assignments`, `incident_responses`, `incident_status_history`, `analyst_activities`, `restricted_resources`, `data_access_requests`, `file_access_logs`, `notifications`, `sse_events`.
  - Append-only triggers on `audit_logs`: `trg_audit_logs_no_update` and `trg_audit_logs_no_delete`.

## 3. Priority Assignment Rules (`backend/priority.py`)
- `priority_score = severity_weight × confidence` (0.0000 to 1.0000).
- Severity weights (`OD-6` proposed): `Normal = 0.0`, `Probe = 0.4`, `DoS = 0.7`, `R2L = 0.8`, `U2R = 1.0`.
- Thresholds (`0 < medium < high <= 1`): `>= 0.60` → `High`, `>= 0.30` → `Medium`, `< 0.30` → `Low`.
- `Normal` flows are `ALLOW`ed (never stored in `alerts`).

## 4. Secure Initial Account Seeding & Adding Analysts
1. Copy `backend/.env.example` to `backend/.env` and set `NIDS_SECRET_KEY` (64 hex chars).
2. Run on an empty database with `NIDS_SKIP_DEFAULT_USERS=1`:
   ```powershell
   $env:NIDS_SKIP_DEFAULT_USERS = "1"
   backend\.venv\Scripts\python.exe backend\seed.py --prompt
   ```
   This creates 1 Admin and 2 Analysts (`must_change_password = 1`) and refuses to run if any user already exists.
3. Additional analysts can be created anytime via Admin UI (`pages/admin.html`) or `POST /api/v1/admin/analysts`.

## 5. Running the Application & Packet Capture Privileges
- **Backend (`http://127.0.0.1:5000`):**
  ```powershell
  cd backend
  $env:NIDS_SECRET_KEY = (& ".\.venv\Scripts\python.exe" -c "import secrets; print(secrets.token_hex(32))")
  $env:NIDS_ENV = "development"
  .\.venv\Scripts\python.exe app.py
  ```
- **Frontend (`http://localhost:8000`):**
  ```powershell
  cd frontend
  ..\backend\.venv\Scripts\python.exe -m http.server 8000
  ```
- **Live Packet Capture Privileges:**
  - **Windows:** Install Npcap and run PowerShell **as Administrator**.
  - **Linux:** Run with `sudo` or grant `cap_net_raw,cap_net_admin=eip` to the Python binary (`setcap`).
  - **macOS:** Run with `sudo` or configure `/dev/bpf*` permissions (`ChmodBPF`).

## 6. Database Backup & Restore (Tested with SQLite Online Backup API)
> Note: Backups are manual (not automatic).
- **Backup:**
  ```powershell
  backend\.venv\Scripts\python.exe -c "import sqlite3; s=sqlite3.connect('backend/data/nids.db'); d=sqlite3.connect('backend/data/nids_backup.db'); s.backup(d); d.close(); s.close()"
  ```
- **Restore (stop backend first):**
  ```powershell
  backend\.venv\Scripts\python.exe -c "import sqlite3; b=sqlite3.connect('backend/data/nids_backup.db'); r=sqlite3.connect('backend/data/nids.db'); b.backup(r); r.close(); b.close()"
  ```

## 7. API & SSE Summary (`/api/v1`)
- **Auth:** `POST /auth/login`, `/auth/otp/verify`, `/auth/logout`, `/auth/heartbeat`, `/auth/change-password`, `GET /auth/me`.
- **Admin Analysts & Sessions:** `POST|GET /admin/analysts`, `GET|PUT /admin/analysts/<id>`, `PATCH /admin/analysts/<id>/status`, `POST /admin/analysts/<id>/reset-password`, `GET /admin/analysts/<id>/{activity,sessions,statistics}`, `POST /admin/sessions/<id>/revoke`.
- **Incidents:** `POST|GET /incidents`, `GET /incidents/<id>`, `POST /incidents/<id>/assign`, `PATCH /incidents/<id>/status`, `POST /incidents/<id>/reopen`, `POST|PATCH /incidents/<id>/tasks`, `POST|GET /incidents/<id>/responses`, `GET /incidents/<id>/history`.
- **Restricted Data Access:** `GET|POST /data-access/resources`, `POST|GET /data-access/requests`, `POST /admin/data-access/<id>/{approve,reject,revoke}`, `GET /data-access/resources/<id>/{content,download}`.
- **Audit & Dashboard:** `GET /admin/audit-logs`, `GET /admin/audit-logs/verify`, `GET /admin/dashboard/snapshot`, `GET /admin/events` (SSE with `Last-Event-ID`).
- **CSV Exports (Admin):** `GET /admin/exports/{analyst-activity,analyst-login-history,sessions,incident-responses,assigned-incidents,pending-incidents,completed-incidents,data-access-requests,audit-logs,analyst-performance,users,detections}`.
- **Notifications:** `GET /notifications`, `PATCH /notifications/<id>/read`.

## 8. Known Limitations
1. **Audit Hash Chain:** SHA-256 chaining + SQLite triggers detect application-level and simple DB tampering, but a user with full OS/SQLite file access could drop triggers and rewrite the entire chain; periodically exporting the latest hash head (`GET /api/v1/admin/audit-logs/verify`) to external/offline storage is recommended.
2. **ML Models:** `backend/models/` has no trained model artifact yet (`detector_status = no_detector_loaded`); four ML models will be plugged into `backend/detector.py` later.
3. **Auth Transport:** Preserves the existing Bearer token (`sessionStorage`) + TOTP MFA architecture of `frontend/js/auth.js` rather than switching to cross-origin `SameSite=Strict` cookies.
4. **Playwright E2E:** Unit, API, and integration tests run via `pytest`; browser E2E automation was not executed.
