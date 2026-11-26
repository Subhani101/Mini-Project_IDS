# NIDS Frontend Reorganisation Plan

**Date:** 2026-11-26  
**Backup Location:** `..\stitch_nids_security_dashboard_BACKUP_20261126-1254` (141 files verified)

---

## 1. Target Structure

```text
stitch_nids_security_dashboard/
├── frontend/
│   ├── index.html                   (entry redirect to pages/login.html)
│   ├── README.md                    (frontend developer guide)
│   ├── pages/
│   │   ├── login.html               (from nids_login/code.html)
│   │   ├── overview.html            (from nids_overview_2/code.html)
│   │   ├── alerts.html              (from nids_alerts_2/code.html)
│   │   ├── alert-detail.html        (from nids_alert_1042/code.html)
│   │   ├── analyse-file.html        (from nids_analyse_file_2/code.html)
│   │   ├── models.html              (from nids_models_2/code.html)
│   │   ├── admin.html               (from nids_users_audit/code.html)
│   │   ├── not-found.html           (from nids_404_not_found/code.html)
│   │   └── access-denied.html       (from nids_access_denied/code.html)
│   ├── css/
│   │   ├── variables.css            (shared design tokens: colours, fonts, spacing, radii)
│   │   ├── base.css                 (reset, scrollbars, typography helpers)
│   │   ├── layout.css               (sidebar, top bar, responsive shell & drawer)
│   │   ├── components.css           (buttons, badges, cards, inputs, tables, tabs)
│   │   ├── pages.css                (page-specific rules such as login spinner/states)
│   │   └── responsive.css           (mobile/tablet media queries & table overflow)
│   ├── js/
│   │   ├── main.js                  (shared sidebar toggle, active nav, logout/notifications)
│   │   ├── api.js                   (central API placeholder module; preserves future contracts)
│   │   ├── auth.js                  (login UI state helpers)
│   │   ├── components.js            (shared UI helpers: toasts, tabs, modals)
│   │   ├── charts.js                (chart helper hook)
│   │   └── pages/
│   │       ├── login.js
│   │       ├── overview.js
│   │       ├── alerts.js
│   │       ├── alert-detail.js
│   │       ├── analyse-file.js
│   │       ├── models.js
│   │       └── admin.js
│   └── assets/
│       └── icons/                   (placeholder-free; inline SVG logo for NIDS brand)
├── documentation/
│   ├── ANALYSIS_BEFORE.md
│   ├── REORGANIZATION_PLAN.md
│   ├── REORGANIZATION_REPORT.md
│   └── DESIGN.md                    (moved from vibrant_inter_design_system/DESIGN.md)
├── _removed/                        (safe quarantine for removed screenshots & _1 drafts)
├── README.md                        (project root guide)
└── .gitignore
```

*Note:* `settings.html` is **not** created because no Settings design exists in the baseline export and we must not invent missing pages. It is documented under Remaining Issues.

---

## 2. File-by-File Action Table

| Current Path | Action | Target Path | Reason |
|---|---|---|---|
| `nids_login/code.html` | Move & rename + split CSS/JS | `frontend/pages/login.html` | Primary Login page |
| `nids_overview_2/code.html` | Move & rename + split CSS/JS | `frontend/pages/overview.html` | Active Overview page |
| `nids_alerts_2/code.html` | Move & rename + split CSS/JS | `frontend/pages/alerts.html` | Active Alerts list page |
| `nids_alert_1042/code.html` | Move & rename + split CSS/JS | `frontend/pages/alert-detail.html` | Alert Detail explanation page |
| `nids_analyse_file_2/code.html` | Move & rename + split CSS/JS | `frontend/pages/analyse-file.html` | Active File Analysis page |
| `nids_models_2/code.html` | Move & rename + split CSS/JS | `frontend/pages/models.html` | Active Models comparison page |
| `nids_users_audit/code.html` | Move & rename + split CSS/JS | `frontend/pages/admin.html` | Admin (Users & Audit) page |
| `nids_404_not_found/code.html` | Move & rename + clean dead JS | `frontend/pages/not-found.html` | 404 Not Found page |
| `nids_access_denied/code.html` | Move & rename + clean dead JS | `frontend/pages/access-denied.html` | 403 Access Denied page |
| `vibrant_inter_design_system/DESIGN.md` | Move | `documentation/DESIGN.md` | Design system reference |
| `nids_overview_1/code.html` | Remove (safe move) | `_removed/nids_overview_1/code.html` | Superseded older Overview draft |
| `nids_alerts_1/code.html` | Remove (safe move) | `_removed/nids_alerts_1/code.html` | Superseded older Alerts draft |
| `nids_analyse_file_1/code.html` | Remove (safe move) | `_removed/nids_analyse_file_1/code.html` | Superseded older Analyse File draft |
| `nids_models_1/code.html` | Remove (safe move) | `_removed/nids_models_1/code.html` | Superseded older Models draft |
| `nids_*/screen.png` (13 files) | Remove (safe move) | `_removed/nids_*/screen.png` | Design export screenshots, unreferenced |
| `.agent/`, `.agents/`, `.gemini/`, `.gsd/`, `adapters/`, `scripts/`, `GSD-STYLE.md`, `PROJECT_RULES.md`, `VERSION`, `model_capabilities.yaml` | **Keep untouched** | Same path | Workspace tooling files; listed under "Needs your decision" |
