# Wardline Aegis VRX — Phase 1 Foundation

AI-powered vulnerability intelligence, exploitability analysis, and risk decision platform.

## Features (Phase 1)

- Authentication (login / logout)
- Dashboard with live CISA KEV feed and EPSS scores
- CVE research workspace (add, search, detail, delete, pagination)
- Evidence notes (full CRUD + search + pagination + CSV export)
- Assessments / Decision Journal (full CRUD + search + pagination + CSV export)
- Professional UI (light/dark theme, font size controls, branding)
- SQLite database (PostgreSQL-ready)
- FastAPI + server-rendered HTML

## Quick Start

1. Clone the repo
2. Create and activate a virtual environment
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Start the application:
   ```bash
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```
5. Open http://localhost:8000
6. Login with `admin` / `changeme`

## Project Structure

```
app/
  main.py          # Application entry point and routes
  config.py        # Settings
  database.py      # SQLAlchemy engine and session
  models.py        # Database models
  api/             # API routers
  static/          # Static assets
data/              # SQLite database
```

## Deployment Notes

- Designed for low-memory single-node operation (Debian 12 Minimal, 4 GB RAM).
- Database file lives in `data/aegis.db`.
- Change `SECRET_KEY` in `.env` before any production use.

## Phase Roadmap

- **Phase 1** (current): Platform foundation
- **Phase 2**: Grok-powered intelligence and asset correlation
- **Phase 3**: Local LLM (Ollama), TimeScope, exploit discovery, advanced analytics

Wardline Security LLC
