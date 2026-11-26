# NIDS Frontend API Contract

All frontend API requests are defined in `frontend/js/api.js` and accessed through `window.NidsData` in `frontend/js/data-service.js`.
When `window.NidsConfig.USE_MOCK` is `true` (default for offline prototype), responses come from `frontend/js/mock-data.js`.
When `USE_MOCK` is `false`, requests are sent to `window.NidsConfig.API_BASE_URL` (default `/api/v1`).

---

## Authentication

### `POST /api/v1/auth/login`
- **Body:** `{ "username": "string", "password": "string" }`
- **Response (`200 OK`):**
```json
{
  "token": "mock-jwt-token-analyst",
  "user": {
    "id": "usr-01",
    "username": "sjenkins",
    "name": "Sarah Jenkins",
    "role": "analyst",
    "email": "sjenkins@nids.local"
  }
}
```

### `POST /api/v1/auth/logout`
- **Response (`200 OK`):** `{ "ok": true }`

### `GET /api/v1/auth/me`
- **Response (`200 OK`):** Current user object (`id`, `username`, `name`, `role`, `email`).

### `GET /api/v1/auth/profile`
- **Response (`200 OK`):** User profile details (`name`, `username`, `email`, `role`, `lastLogin`).

---

## Alerts & Triage

### `GET /api/v1/alerts`
- **Query params:** `search`, `attackType` (`Normal|DoS|Probe|R2L|U2R`), `priority` (`High|Medium|Low`), `status` (`Unreviewed|Confirmed Attack|False Positive`)
- **Response (`200 OK`):** Array of alert objects.

#### Alert Object Schema
```json
{
  "id": "ALT-2048",
  "timestamp": "2026-11-26T11:42:18Z",
  "srcIp": "10.20.4.17",
  "srcPort": 49152,
  "dstIp": "192.168.1.10",
  "dstPort": 80,
  "protocol": "TCP",
  "service": "http",
  "attackType": "DoS",
  "confidence": 0.96,
  "severityWeight": 1.0,
  "priorityScore": 0.96,
  "priority": "High",
  "status": "Unreviewed",
  "model": "Random Forest",
  "explanationMethod": "TreeSHAP",
  "topFeatures": [
    { "name": "serror_rate", "value": "1.00", "contribution": 0.42 },
    { "name": "count", "value": "511", "contribution": 0.31 }
  ]
}
```
Note: `priorityScore = severity_weight * confidence`.

### `GET /api/v1/alerts/:id`
- **Response (`200 OK`):** Single alert object matching `id` (or `404` if not found).

### `POST /api/v1/alerts/:id/review`
- **Body:** `{ "decision": "Confirmed Attack | False Positive", "note": "string" }`
- **Response (`200 OK`):** Updated alert object.

---

## Statistics & Replay

### `GET /api/v1/stats/summary`
- **Response (`200 OK`):**
```json
{
  "totalFlows": 22544,
  "totalAlerts": 1284,
  "highPriority": 42,
  "activeModels": 4,
  "replayStatus": "Idle"
}
```

### `GET /api/v1/stats/timeseries`
- **Query params:** `range` (`1h|6h|24h|7d`)
- **Response (`200 OK`):** Array of `{ "time": "ISO-8601", "normal": 120, "attack": 14 }`.

### `POST /api/v1/replay/start` & `POST /api/v1/replay/stop`
- **Body (`start`):** `{ "dataset": "NSL-KDD Test+", "speed": 20 }`
- **Response (`200 OK`):** `{ "status": "running" | "stopped" }`

---

## File Analysis & Models

### `POST /api/v1/analyse/file`
- **Body:** `multipart/form-data` with `.csv` file (41 NSL-KDD columns, max 20 MB), `task` (`5-class|binary`), `model` (`ensemble|rf|xgboost|lstm|transformer`), `explain` (`boolean`).
- **Response (`200 OK`):** `{ "rowsAnalysed": 1000, "summary": { "Normal": 620, "DoS": 240, "Probe": 95, "R2L": 35, "U2R": 10 }, "results": [] }`

### `GET /api/v1/models`
- **Query params:** `scope` (`5class|binary`)
- **Response (`200 OK`):** Array of model objects (`Random Forest`, `XGBoost`, `LSTM`, `Transformer`). Metrics (`accuracy`, `macroF1`, `precision`, `recall`, `latencyMs`) are `null` until backend training/evaluation completes.

---

## Admin, Settings, Sensors, Reports & Incidents

- `GET /api/v1/admin/users` — List users (`id`, `username`, `name`, `role`, `status`).
- `GET /api/v1/admin/audit` — List audit log entries (`timestamp`, `user`, `action`, `target`).
- `GET /api/v1/settings` & `PUT /api/v1/settings` — Read/update thresholds and replay speed.
- `GET /api/v1/sensors` — Simulated NSL-KDD replay nodes.
- `GET /api/v1/reports` — Generated evaluation reports.
- `GET /api/v1/incidents` — Incident response playbooks and simulated rules.
