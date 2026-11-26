# NIDS Frontend

Frontend web application for **Network Intrusion Detection and Traffic Analysis (NIDS)**, a final-year student project evaluating ML/DL models on the **NSL-KDD** dataset.

## Running Locally (Offline)

No build step or backend server is required to preview the frontend:

```bash
cd frontend
python -m http.server 8000
```

Open `http://localhost:8000` in your browser.

### Prototype Sign-In Credentials
- **Analyst:** `sarah.jenkins@campus.edu` / `nids2026`
- **Admin:** `admin@campus.edu` / `admin2026`

## Folder Structure

- `index.html` - Public landing page
- `pages/` - 19 application & portal pages (`login.html`, `overview.html`, `alerts.html`, `alert-detail.html`, `analyse-file.html`, `models.html`, `admin.html`, `settings.html`, `incident-response.html`, `sensor-fleet.html`, `reports.html`, `profile.html`, `access-denied.html`, `not-found.html`, `capabilities.html`, `architecture.html`, `compliance.html`, `ml-models.html`, `request-demo.html`)
- `css/` - Modular stylesheets (`variables.css`, `base.css`, `layout.css`, `components.css`, `pages.css`, `responsive.css`)
- `js/config.js` - `USE_MOCK` flag and `API_BASE_URL`
- `js/mock-data.js` - Sample NSL-KDD data, credentials, and CSV generator
- `js/data-service.js` - Unified data layer (`NidsData`) switching between mock data and `fetch()`
- `js/api.js` - Endpoint URL definitions (see `API_CONTRACT.md`)
- `js/auth.js` - Session storage auth and role guards (`NidsAuth`)
- `js/components.js` - Inline SVG icon sprite (`NidsUI.icon`), toast, date/number formatting
- `js/pages/` - Page-specific scripts

## Connecting the Backend Later

1. Build the Python Flask API matching `frontend/API_CONTRACT.md`.
2. In `frontend/js/config.js`, set `USE_MOCK: false` and configure `API_BASE_URL` (default `/api/v1`).

Note: The `scripts/` folder at the repository root is separate and untouched.
