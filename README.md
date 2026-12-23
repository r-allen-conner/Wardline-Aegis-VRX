# Wardline Aegis VRX

AI-powered vulnerability intelligence, exploitability analysis, and risk decision platform.


## Key Features (Current)

- CTEM Findings with priority scoring, SLA status, and verification
- Exception Requests with Approve / Deny workflow
- AI exploitability assessments and risk-justification write-ups
- TimeScope historical view with date-range filters
- Automated Weekly Scoreboard with AI summary
- AI Dashboard Builder & Executive Document Generator
- Pluggable AI (Ollama local or OpenRouter)
- Vendor import templates (Tenable, Qualys, Rapid7, Defender, CrowdStrike)
- Settings hub with Change Password
- Enterprise manuals in `docs/`

## Features (Phase 1)

- CVE research workspace with NVD / CISA KEV / EPSS enrichment
- Asset inventory and correlation
- Evidence repository
- Assessments & Decision Journal
- CTEM Findings with priority scoring, SLA status, and verification
- Exception Requests (risk acceptance) with Approve/Deny
- Weekly Scorecard and Automated Scoreboard with AI summary
- Preloaded vendor import templates (Tenable, Qualys, Rapid7, Defender, CrowdStrike)
- Pluggable AI provider (Ollama local or OpenRouter / OpenAI-compatible)
- AI Dashboard Builder & Executive Document Generator

## Quick Start (Windows / Git Bash)

cd /d/Projects/Wardline-Aegis-VRX
source venv/Scripts/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

Open http://localhost:8000

Default login (change after first use):
Username: admin
Password: changeme (or the password set in your init script)

## AI Configuration

1. Go to AI Settings
2. Choose provider (Ollama or OpenRouter)
3. Enter Base URL, Model, and API Key if required
4. Save

## Docker (optional)

A Dockerfile can be added for single-node deployment. The application is designed to run with low memory on Debian 12.


## Deployment Guides

- [Debian 12 Minimal on VMware](docs/Debian-Minimal-Install-for-Wardline-Aegis.pdf) — step-by-step guide for a low-memory single-node install.

## UI Theme

The application uses a professional dark-navy + blue-accent theme:

- Stylesheet: `app/static/aegis-theme.css` (served at `/static/aegis-theme.css`)
- Base template: `app/templates/base.html` already links the theme
- Features: KPI cards, refined tables, severity badges, modern header, and consistent forms

## Documentation

- [Enterprise Installation & Operations Manual (PDF)](docs/Wardline_Aegis_VRX_Manual.pdf)
- [Enterprise Installation & Operations Manual (Word)](docs/Wardline_Aegis_VRX_Manual.docx)
- [Manual package notes](docs/README.txt)

## License

Proprietary - Wardline Security LLC


## Security Notes (Production)

- Change the default admin password immediately after first login.
- Set a long random SECRET_KEY in the .env file.
- Do not expose the application directly to the internet without a reverse proxy and HTTPS.
- Review and restrict the AI provider API keys.
- Regularly export and back up the SQLite database (data/aegis.db).
