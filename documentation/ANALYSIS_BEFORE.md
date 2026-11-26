# NIDS Frontend — Baseline Analysis (Before Reorganisation)

**Date:** 2026-11-26  
**Workspace:** `C:\Users\Dell\Music\mini project nids\stitch_nids_security_dashboard\stitch_nids_security_dashboard`  
**Status:** Read-only baseline inventory taken prior to moving or editing any project file.

---

## 1. Directory Tree & File Sizes (Design Export Scope)

The workspace contains **27 Stitch design-export files** across 14 folders (4,795,944 bytes total, after `nids_alerts_1/code.html` at 52,338 B), plus **96 unrelated GSD/agent scaffolding files** (`.agent/`, `.agents/`, `.gemini/`, `.gsd/`, `adapters/`, `scripts/`, `GSD-STYLE.md`, `PROJECT_RULES.md`, `VERSION`, `model_capabilities.yaml`) left untouched.

| Path | Size (bytes) | Category |
|---|---:|---|
| `nids_login/code.html` | 15,203 | HTML page |
| `nids_login/screen.png` | 101,423 | Screenshot |
| `nids_overview_1/code.html` | 37,049 | HTML page (older draft) |
| `nids_overview_1/screen.png` | 454,952 | Screenshot |
| `nids_overview_2/code.html` | 30,451 | HTML page (target) |
| `nids_overview_2/screen.png` | 304,721 | Screenshot |
| `nids_alerts_1/code.html` | 52,338 | HTML page (older draft) |
| `nids_alerts_1/screen.png` | 507,179 | Screenshot |
| `nids_alerts_2/code.html` | 40,396 | HTML page (target) |
| `nids_alerts_2/screen.png` | 285,303 | Screenshot |
| `nids_alert_1042/code.html` | 50,195 | HTML page |
| `nids_alert_1042/screen.png` | 439,048 | Screenshot |
| `nids_analyse_file_1/code.html` | 34,527 | HTML page (older draft) |
| `nids_analyse_file_1/screen.png` | 495,541 | Screenshot |
| `nids_analyse_file_2/code.html` | 45,658 | HTML page (target) |
| `nids_analyse_file_2/screen.png` | 204,883 | Screenshot |
| `nids_models_1/code.html` | 38,857 | HTML page (older draft) |
| `nids_models_1/screen.png` | 499,060 | Screenshot |
| `nids_models_2/code.html` | 37,643 | HTML page (target) |
| `nids_models_2/screen.png` | 437,128 | Screenshot |
| `nids_users_audit/code.html` | 45,274 | HTML page |
| `nids_users_audit/screen.png` | 260,981 | Screenshot |
| `nids_404_not_found/code.html` | 13,589 | HTML page |
| `nids_404_not_found/screen.png` | 107,774 | Screenshot |
| `nids_access_denied/code.html` | 13,931 | HTML page |
| `nids_access_denied/screen.png` | 121,915 | Screenshot |
| `vibrant_inter_design_system/DESIGN.md` | 2,997 | Design system doc |

---

## 2. HTML Page Mapping (10 Expected Pages)

| # | Expected Page | Baseline File(s) | Status |
|---|---|---|---|
| 1 | Login | `nids_login/code.html` | Present |
| 2 | Overview | `nids_overview_2/code.html` (active), `nids_overview_1/code.html` (superseded) | **Duplicated (2)** |
| 3 | Alerts | `nids_alerts_2/code.html` (active), `nids_alerts_1/code.html` (superseded) | **Duplicated (2)** |
| 4 | Alert Detail | `nids_alert_1042/code.html` | Present |
| 5 | Analyse File | `nids_analyse_file_2/code.html` (active), `nids_analyse_file_1/code.html` (superseded) | **Duplicated (2)** |
| 6 | Models | `nids_models_2/code.html` (active), `nids_models_1/code.html` (superseded) | **Duplicated (2)** |
| 7 | Admin (Users & Audit) | `nids_users_audit/code.html` | Present |
| 8 | Settings | *None* | **MISSING** |
| 9 | 404 Not Found | `nids_404_not_found/code.html` | Present |
| 10 | Access Denied | `nids_access_denied/code.html` | Present |

No unknown HTML pages exist.

---

## 3. Assets Inventory

- **Local CSS files:** 0 (all styles are inline `<style>` blocks + Tailwind CDN + inline Tailwind config `<script>`).
- **Local JS files:** 0 (all JS is inline `<script>` inside `code.html` + inline `onclick`/`onchange`/`onsubmit`/`onkeyup` attributes).
- **Local fonts/icons/images:** 0.
- **Screenshots:** 13 `screen.png` files (none referenced by any HTML, CSS, or JS).
- **Documentation:** 1 (`vibrant_inter_design_system/DESIGN.md`).

---

## 4. Dependency Map & External Dependencies

Every HTML page references:
- **External JS (CDN):** `https://cdn.tailwindcss.com` (with `?plugins=forms,container-queries` on `overview_2`, `alerts_2`, `models_2`, `users_audit`, `404`, `access_denied`).
- **External Fonts (Google Fonts):**
  - `Material Symbols Outlined` on all authenticated/error pages (12 of 13 HTML pages; not on `nids_login`).
  - `Inter` on all 13 HTML pages.
  - `IBM Plex Mono` on `nids_login`, `nids_overview_2`, `nids_alerts_2`, `nids_404_not_found`, `nids_access_denied`.
  - `JetBrains Mono` on `nids_alert_1042`, `nids_analyse_file_2`, `nids_models_2`, `nids_users_audit` (plus `_1` drafts).
- **External `<img>` URLs (on 10 of 13 pages; absent on `login`, `alert_1042`, `analyse_file_2`):**
  - Sidebar NIDS logo (`https://lh3.googleusercontent.com/aida/ALJJyrAQpQjex-...`): returns `200 OK text/html` (Google auth wall, **broken image**).
  - User avatar (`https://lh3.googleusercontent.com/aida-public/AB6AXuBvUjME8X...`): returns `200 OK image/jpeg`.
- **Internal navigation links:** Every sidebar/page `<a href="...">` across all 13 pages is a `#` placeholder (`6` to `9` per page; `0` real cross-page links). No `window.location` redirects exist.
- **CSS `url()` / `@import`:** None.

---

## 5. Entry Point & Navigation

- **Entry point:** No root `index.html` exists. Users must log in at `nids_login/code.html`, then navigate to `nids_overview_2/code.html`.
- **Sidebar navigation items (across authenticated pages):** Overview, Alerts (badge `14`), Analyse File, Models, Users & Audit, Settings (no page file exists).

---

## 6. Duplicates & Repeated Code

- **Exact file duplicates:** None (all 27 design-export files have distinct MD5 hashes).
- **Near-duplicate pages (4 pairs):** `nids_overview_1` vs `_2`, `nids_alerts_1` vs `_2`, `nids_analyse_file_1` vs `_2`, `nids_models_1` vs `_2`. The `_2` versions align with the NIDS scope and interactive state requirements; `_1` versions are earlier divergent drafts.
- **Repeated inline code:**
  - Every page duplicates the `<script>tailwind.config = ...</script>` block (2,078–3,063 chars each) and `<style>` base reset (`margin: 0; padding: 0; overscroll-behavior: none; ::-webkit-scrollbar { display: none; }`).
  - Every authenticated page duplicates the sidebar (`<aside>`) and top bar (`<header>`).
  - `nids_404_not_found` and `nids_access_denied` contain copy-pasted `<script>` (`switchState` and `toggleReplay`, 2,230 chars) from `nids_overview_2` referencing non-existent DOM IDs (`stateDefault`, `stateLoading`, `stateEmpty`, `tabDefault`, `tabLoading`, `tabEmpty`, `replayText`, `replayIcon`, `replayIndicator`, `replayBtn`).

---

## 7. Unused Files

- All 13 `screen.png` files (not referenced by any code).
- The 4 superseded `_1` HTML files (`nids_overview_1/code.html`, `nids_alerts_1/code.html`, `nids_analyse_file_1/code.html`, `nids_models_1/code.html`).

---

## 8. API Calls

- **None present.** Grep across all 13 HTML files for `fetch`, `axios`, `XMLHttpRequest`, `EventSource`, and `<form action=...>` returned **0** API endpoints. All interactions are client-side DOM state previews. `<form>` tags use `onsubmit="event.preventDefault(); ..."`.

---

## 9. Backend, Database, Configuration & Secret-Looking Files

- **Backend / Database:** None in this workspace.
- **Config / Secret files:** None (`.env`, private keys, credentials, or `.db` files do not exist in this workspace). Only a template file `.gsd/templates/token_report.md` matched the substring `token`.

---

## 10. Baseline Runtime & Static Verification State

Served via `python -m http.server 8765`:

- **HTTP Load Check:** All 13 `code.html` files returned `200 OK`.
- **Browser Check Limitation:** The `browser` subagent could not connect to Chrome (`DevToolsActivePort` missing — Chrome remote debugging not enabled), and headless `chrome.exe` exited with code 1 in this environment. Visual inspection of the baseline `screen.png` exports + programmatic DOM/JS/HTTP checks were recorded instead:
  - **Broken image in baseline:** The sidebar NIDS logo URL (`lh3.googleusercontent.com/aida/...`) returns `text/html` instead of an image, causing a broken `<img>` icon visible in the `screen.png` screenshots.
  - **Broken navigation links:** All sidebar and CTA links (`Go to Overview`, `Back to Alerts`, `View all alerts`, `Sign in with a different account`) point to `href="#"` and do not navigate between pages.
  - **JS syntax:** `node --check` found `0` syntax errors across all inline `<script>` blocks.
  - **Broken DOM ID references:** `nids_404_not_found` and `nids_access_denied` reference 10 non-existent DOM IDs (`stateDefault`, etc.) inside unused copy-pasted JS. `nids_alert_1042` references `audit-saved-entry` safely via conditional existence checks.
  - **Inconsistent design details:** `nids_users_audit` uses teal `#006686` (`bg-primary`) instead of `#1D4ED8`; `404` and `access_denied` use `#7dd3fc` (`bg-primary-container`) for primary CTAs; 4 pages use `JetBrains Mono` while 5 use `IBM Plex Mono`.
