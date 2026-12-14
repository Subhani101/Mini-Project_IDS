# NIDS — Network Intrusion Detection and Traffic Analysis

Final-year student project for network intrusion detection and explainable traffic analysis using the **NSL-KDD** dataset (41 features, 5 classes: Normal, DoS, Probe, R2L, U2R).

## Project Components

- **`frontend/`** — Static HTML/CSS/Vanilla JS web interface (see [frontend/README.md](frontend/README.md) and [frontend/API_CONTRACT.md](frontend/API_CONTRACT.md)).
- **`scripts/`** — Utility scripts (kept separate).
- **Backend / ML** — To be built separately in Python (Flask + scikit-learn / PyTorch).

## Quick Start

### Recommended: start backend + frontend together (Windows PowerShell)

```powershell
cd backend
.\start_all.ps1
```

The launcher creates the virtual environment, installs dependencies, starts the Flask API on
`http://127.0.0.1:5000`, and serves the frontend with an `/api/*` reverse proxy on
`http://localhost:8000`.

### Frontend only (backend already running)

```bash
cd frontend
python serve.py
```

Visit `http://localhost:8000` in your browser. `serve.py` proxies `/api/*` to the Flask backend,
so the real frontend works without CORS or hard-coded ports.
