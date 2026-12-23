# Wardline Aegis VRX — Start Guide

## Quick Start (Windows / Git Bash)

1. Open a terminal in the project folder.
2. Activate the virtual environment:
   source venv/Scripts/activate
3. Start the server:
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
4. Open http://localhost:8000
5. Log in with admin / change-me-now (change the password under Settings).

## Current Features

- Dashboard with live KEV and EPSS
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
