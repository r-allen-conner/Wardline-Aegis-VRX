# Wardline Aegis VRX Architecture

## Overview

Wardline Aegis VRX is an AI-powered vulnerability intelligence, exploitability research, threat context correlation, and risk assessment platform.

The platform is designed to help analysts determine:

- Does this CVE affect us?
- Which assets are affected?
- Is exploitation realistic?
- What compensating controls exist?
- What action should be taken?

---

## High-Level Architecture

```text
+---------------------------+
|       HTMX Frontend       |
+------------+--------------+
             |
             v
+---------------------------+
|       FastAPI API         |
+------------+--------------+
             |
             v
+---------------------------+
|     Business Services     |
+------------+--------------+
             |
             v
+---------------------------+
|        SQLite DB          |
+------------+--------------+
             |
             v
+---------------------------+
|  External Intelligence    |
| NVD / KEV / EPSS / CVE    |
+---------------------------+
```

---

## Core Modules

### Authentication

Responsibilities:

- User login
- Session management
- Role management
- Password security

### Vulnerability Intelligence

Responsibilities:

- CVE ingestion
- CVSS processing
- EPSS enrichment
- KEV correlation
- Historical tracking

### Asset Correlation

Responsibilities:

- Asset imports
- Software mapping
- CPE matching
- Exposure analysis

### Research Workspace

Responsibilities:

- Analyst notes
- Research tracking
- Decision recording
- Evidence management

### Reporting

Responsibilities:

- Technical reports
- Executive reports
- PDF export
- DOCX export

### TimeScope

Responsibilities:

- Historical replay
- Risk evolution
- Analyst history
- Platform snapshots

---

## Technology Stack

### Frontend

- HTMX
- Jinja2
- HTML
- CSS

### Backend

- FastAPI
- Python 3.12

### Database

- SQLite (Phase 1)
- PostgreSQL (Future)

---

## External Integrations

- NVD
- CVE.org
- CISA KEV
- EPSS

Future:

- Microsoft Advisories
- VMware Advisories
- Oracle Advisories
- Citrix Advisories
- F5 Advisories
- ExploitDB
- GitHub PoC Sources

---

## Design Principles

- Simplicity
- Low Memory Utilization
- Modular Design
- Security First
- Maintainability
- Enterprise Scalability
