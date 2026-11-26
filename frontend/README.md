# NIDS Frontend

## Folder Structure

- `index.html` — Public landing page (Enterprise Network Intrusion Detection)
- `pages/` — 19 HTML pages:
  - Public portal: `capabilities.html`, `architecture.html`, `compliance.html`, `ml-models.html`, `request-demo.html`
  - Dashboard & auth: `login.html`, `overview.html`, `alerts.html`, `alert-detail.html`, `incident-response.html`, `analyse-file.html`, `models.html`, `sensor-fleet.html`, `reports.html`, `admin.html`, `settings.html`, `profile.html`, `not-found.html`, `access-denied.html`
- `css/` — Shared stylesheets:
  - `variables.css` — Design tokens (colors, typography, spacing, radii)
  - `base.css` — Base reset and typography rules
  - `layout.css` — Sidebar, topbar, main shell grid
  - `components.css` — Reusable UI components (cards, buttons, badges, tables)
  - `pages.css` — Page-specific overrides
  - `responsive.css` — Mobile drawer and responsive breakpoints
- `js/` — Shared modules (`api.js`, `auth.js`, `components.js`, `charts.js`, `main.js`, `tailwind-config.js`) and `js/pages/` for page-specific logic
- `assets/icons/` — Local SVG logo (`nids-logo.svg`)

## Naming Conventions

- HTML pages: `lowercase-with-hyphens.html`
- CSS files: `lowercase-with-hyphens.css`
- Page JS files: `pages/<page-slug>.js` matching the HTML page name

## Running Locally

```bash
cd frontend
python -m http.server 8000
```

Open `http://localhost:8000/pages/login.html`.

## Adding a New Page

1. Copy the shared `<head>`, `<aside id="nids-sidebar">`, and `<header class="nids-topbar">` shell from `pages/overview.html`.
2. Set `data-page="<page-slug>"` on `<body>` so `js/main.js` highlights the active sidebar item.
3. Add a matching `<a class="nids-nav-item" data-nav-page="<page-slug>" href="<page-slug>.html">` entry to the sidebar across all post-login pages.
4. Put any page-specific JavaScript in `js/pages/<page-slug>.js` and register any API endpoints in `js/api.js`.
