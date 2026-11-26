# NIDS — Network Intrusion Detection & Traffic Analysis

NIDS is an enterprise Network Intrusion Detection and Traffic Analysis frontend dashboard designed for security analysts and system administrators.

## Project Structure

```text
NIDS/
├── frontend/
│   ├── index.html                  # Entry redirect to pages/login.html
│   ├── pages/                      # 14 application HTML pages
│   ├── css/                        # Shared design tokens, layout, components, responsive CSS
│   ├── js/                         # Shared API, auth, UI, charts, Tailwind config & page scripts
│   ├── assets/
│   │   └── icons/nids-logo.svg     # Local SVG brand logo
│   └── README.md                   # Frontend-specific developer guide
├── documentation/
│   ├── ANALYSIS_BEFORE.md          # Baseline inventory prior to reorganization
│   ├── DESIGN.md                   # Design system reference
│   ├── NIDS_OPERATIONS_DESIGN.md   # Operations system design specification
│   ├── REORGANIZATION_PLAN.md      # Initial reorganization plan
│   └── REORGANIZATION_REPORT.md    # Final reorganization & verification report
└── _removed/                       # Safely quarantined raw exports & unused screenshots
```

## Running the Frontend Locally

No build step is required. Serve the `frontend/` directory using Python's built-in HTTP server:

```bash
cd frontend
python -m http.server 8000
```

Then open:
- Entry / Login: `http://localhost:8000/pages/login.html` (or `http://localhost:8000/`)
- Overview Dashboard: `http://localhost:8000/pages/overview.html`

## Page Flow

- **Public Portal**: `index.html` (Landing), `pages/capabilities.html`, `pages/architecture.html`, `pages/compliance.html`, `pages/ml-models.html`, `pages/request-demo.html`
- **Authentication**: `pages/login.html` → `pages/overview.html`
- **Primary Operations**: `overview.html`, `alerts.html`, `alert-detail.html`, `incident-response.html`, `analyse-file.html`, `models.html`, `sensor-fleet.html`, `reports.html`
- **Administration**: `admin.html`, `settings.html`, `profile.html`
- **System States**: `not-found.html`, `access-denied.html`

## Backend & Database Status

- **Backend / Database**: Not yet implemented. All API endpoints are centralized in `frontend/js/api.js` under `window.NidsApi` ready for future backend integration.
