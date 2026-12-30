# Wardline Aegis VRX

**Vulnerability intelligence, exploitability analysis and risk decision support for enterprise security teams.**

Wardline Aegis VRX (Vulnerability Research eXchange) brings CVE intelligence, asset context, analyst evidence and remediation tracking into one web application, to help follow-the-sun teams decide what to fix first and record why.

> **Status:** Phase 1, in active development. Intended for local and lab use; not yet hardened for internet exposure.

## A quick look

### See where you stand

The dashboard totals tracked CVEs, assets, evidence and SSVC decisions. A team lead can see at a glance how much needs action now and how much is still undecided.

*Screenshots use fictional sample data.*

<img src="docs/screenshots/dashboard.png" alt="Dashboard with CVE, asset and SSVC decision counts" width="900">

### Put the signals side by side

CVSS, KEV status, EPSS, the SSVC decision and possibly affected assets share one row, so analysts can triage on evidence of exploitation and business context, not severity alone.

<img src="docs/screenshots/cve-list.png" alt="CVE list showing severity, CVSS, KEV, SSVC, EPSS and possible assets" width="900">

### Record why, not just what

Four questions from CISA's decision tree lead to Track, Track*, Attend or Act. A reason is required to save, which gives leadership and auditors a traceable basis for each priority.

<img src="docs/screenshots/ssvc-decision.png" alt="SSVC calculator with four answers and an Act decision" width="600">

### Follow it through to closure

Each finding has an owner, a due date and an SLA status, with shorter deadlines for known exploited vulnerabilities. This helps remediation stay accountable across teams and shifts.

<img src="docs/screenshots/findings.png" alt="Findings table with KEV, SSVC, SLA status, owner and due date" width="900">

## Features

### Vulnerability intelligence
- CVE tracking enriched with NVD data, CISA Known Exploited Vulnerabilities (KEV) and EPSS scores
- Dashboard with live counts and security news feeds
- TimeScope historical view with date filters

### Assets
- Asset / CMDB import from CSV or XLSX
- Column templates for Tenable, Qualys, Rapid7, Microsoft Defender and CrowdStrike asset exports

### Analysis and remediation
- Evidence notes and assessments
- SSVC decisions using CISA's decision tree, saved per CVE with reason, author and history
- Suggested SSVC answers from KEV and CISA's published data, confirmed by the analyst
- SSVC decisions shown on CVEs, Findings and the Dashboard, and included in exports
- Default SSVC mission impact per asset, used in suggestions
- Search, date and decision filters, 5-row pages, export, archiving and admin-only permanent delete for SSVC decisions
- Optional AI second opinion on SSVC answers, using public CVE data only
- Findings tracking (CTEM) with SLA status, verification, and archive / restore for closed findings
- One-click KEV refresh that shortens deadlines for newly listed CVEs
- Admin-configurable remediation deadlines, with shorter ones for KEV+ findings
- Exception requests that only admins approve or deny, with one final decision each
- Scorecard and automated scoreboard
- CSV / XLSX export

### AI assistance (optional)
- Works with a local Ollama model or an OpenAI-compatible provider
- Technical write-ups, exploitability notes and residual risk justifications

### Interface
- Consistent dark theme with colour-coded severity, KEV, SLA and status badges
- Selectable colour themes, including a light mode, and adjustable text size

### Administration and security
- Admin and analyst roles
- User management: add users, change roles, reset passwords, disable or delete accounts
- Passwords hashed with bcrypt
- Forged-request (CSRF) protection and lockout after repeated failed logins
- Factory reset requires the password again and signs everyone out
- Passphrase-encrypted backup export (AES-256-GCM, scrypt), with a file check
- Restore with preview, automatic safety copy and all-or-nothing loading
- Record deletion, approvals, archiving and factory reset limited to admins
- Names recorded from the signed-in account
- Typed text is escaped on pages, and spreadsheet exports block formulas

## Roadmap

Current release: 1.0.0.

| Item | Status |
| --- | --- |
| Stakeholder-Specific Vulnerability Categorization (SSVC) | Available |
| Review of analyst permissions | Done |
| HTTPS for network use ([setup](docs/HTTPS.md)) | Available |

### SSVC
[SSVC](https://www.cisa.gov/ssvc) is a decision-tree approach to prioritization. Using CISA's model, each vulnerability receives one of four decisions: **Track**, **Track\*** , **Attend** or **Act**, with the reasoning recorded for audit.

See [docs/roadmap.md](docs/roadmap.md) for the full plan.

## Tech stack
Python, FastAPI, SQLAlchemy, SQLite

## Quick start (Windows, Git Bash)

```bash
git clone https://github.com/r-allen-conner/Wardline-Aegis-VRX.git
cd Wardline-Aegis-VRX
python -m venv venv
source venv/Scripts/activate
pip install -r requirements.txt
mkdir -p data
python scripts/init_db.py
uvicorn app.main:app --port 8000
```

Run the tests with `pip install -r requirements-dev.txt` and `python -m pytest`.

Open http://localhost:8000 and sign in with `admin` / `changeme`. **Change this password immediately** under Settings. (A factory reset sets it to `change-me-now`.)

For Linux, Docker or VMware, see [START_GUIDE.md](START_GUIDE.md).

## Documentation
- [Manual (PDF)](docs/Wardline_Aegis_VRX_Manual.pdf)
- [Architecture](docs/architecture.md)
- [Roadmap](docs/roadmap.md)
- [SSVC guide for analysts](docs/SSVC_Guide.md)

## License

Copyright 2026 Reggie A. Conner

Licensed under the Apache License, Version 2.0. See the [LICENSE](LICENSE) file for the full text.

This tool is intended strictly for authorized defensive security operations and research.
