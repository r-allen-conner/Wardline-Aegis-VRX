# Wardline Aegis VRX — Start Guide

## Quick Start (Windows / Git Bash)

1. Open a terminal in the project folder.
2. Activate the virtual environment:
   source venv/Scripts/activate
3. Start the server:
   uvicorn app.main:app --reload --port 8000
   (This allows access from this computer only. For HTTPS or other PCs, see docs/HTTPS.md.)
4. Open http://localhost:8000
5. Log in with admin / changeme on a new installation, or change-me-now after a factory reset.
   Change the password under Settings.

## Current Features

- Dashboard with KEV briefing, SSVC totals and security news
- CVEs, Assets, Evidence, Assessments
- CTEM Findings and Exception Requests
- AI Settings, AI Builder, AI Write-ups, and Exploitability Assessments
- TimeScope historical view
- Scorecard and Automated Scoreboard
- Enterprise manuals in the docs/ folder

## Documentation

- Full enterprise manual: docs/Wardline_Aegis_VRX_Manual.pdf
- Word version: docs/Wardline_Aegis_VRX_Manual.docx

## Notes

- Change the default password after first login.
- AI features require configuration under Settings → AI Provider Settings.
- For Docker, see the Dockerfile in the project root.

## Docker (Alternative)

Build and run with Docker:

docker build -t wardline-aegis-vrx .
docker run --rm -p 127.0.0.1:8000:8000 wardline-aegis-vrx

Open http://localhost:8000

## VMware / Local Linux Guest

For higher security isolation, copy the project to a Debian 12 Minimal guest in VMware Workstation, install Python 3.12, create a venv, and run the same uvicorn command. The application is designed for low-memory single-node use.

## HTTPS

See [docs/HTTPS.md](docs/HTTPS.md) for local and network mode.
