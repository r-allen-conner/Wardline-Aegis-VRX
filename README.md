# Wardline Aegis VRX

**Vulnerability Research eXchange**

Wardline Aegis VRX is an AI-powered vulnerability intelligence, exploitability analysis, and risk decision platform built for enterprise security teams. It helps follow-the-sun analyst groups answer the questions that matter during vulnerability operations:

- Does this CVE affect us?
- Which assets are exposed?
- Is exploitation realistic right now?
- What compensating controls already exist?
- What action should be taken, and what evidence supports that decision?

## Problems It Solves

Most organizations struggle with the same operational gaps:

- Vulnerability scanners produce volume, not decision-quality insight.
- CVE data, asset inventory, exploitability research, and analyst judgment live in separate tools.
- Risk acceptance and exception processes are informal or spreadsheet-driven.
- Shift handoffs and executive reporting require manual effort every cycle.
- Historical context (what was known, decided, and justified at a point in time) is lost.

Wardline Aegis VRX centralizes these workflows into a single, low-resource platform that remains usable on modest hardware (Debian 12, 4 GB RAM) while remaining ready for commercial deployment under Wardline Security LLC.

## Current Features (Phase 1 + CTEM Foundation)

- **CVE Intelligence** — Enrichment from NVD, CISA KEV, EPSS, and vendor sources with automatic refresh.
- **Asset Inventory** — Hostname, IP, criticality, and ownership tracking with CVE correlation.
- **Evidence Repository** — Attach and retrieve supporting artifacts for decisions.
- **Assessment Workflow** — Analyst-driven risk ratings, decisions, and recommendations with full audit trail.
- **Findings (CTEM)** — Remediation tracking with severity, priority scoring, ownership, due dates, and source attribution.
- **Exception Requests** — Structured risk-acceptance workflow with rationale, compensating controls, risk owner, and expiration.
- **Authentication & Roles** — Secure login with role-based access.
- **Dark Theme UI** — Fast, server-rendered interface optimized for analyst use.
- **SQLite Backend** — Zero-config database that remains portable; PostgreSQL support planned.

## Architecture

- **Backend**: FastAPI + Python 3.12
- **Frontend**: HTMX + Jinja2 + pure HTML/CSS
- **Database**: SQLite (PostgreSQL-ready)
- **Deployment**: Single-node, Docker-ready, local execution
- **Design goals**: Low memory footprint, modularity, maintainability, commercial viability

## Roadmap Highlights

- **Phase 2**: Grok-powered intelligence, deeper asset correlation, and executive document generation.
- **Phase 3**: Local Ollama LLM support, TimeScope historical analysis, exploit intelligence discovery, and attack-path modeling.
- Preloaded vendor import templates (Tenable, Qualys, Rapid7, Microsoft Defender, CrowdStrike, etc.).
- Weekly scorecards, verification evidence, and custom dashboard builder.

## Getting Started

See the project’s start guide for full VMware + Debian 12 installation steps.  
Quick local start (after cloning and creating a virtual environment):

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
