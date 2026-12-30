# Wardline Aegis VRX Roadmap

## Vision

Wardline Aegis VRX is being developed into an enterprise vulnerability intelligence and research platform focused on exploitability analysis, asset correlation, threat intelligence enrichment, and risk-based decision support.

---

# Phase 1 - Core Platform

Status: Delivered in 1.0.0, except the deferred items below

## Objectives

Establish the platform foundation.

### Deliverables

- FastAPI Backend
- HTMX Frontend
- SQLite Database
- User Authentication
- Dashboard
- NVD Integration
- CVE.org Integration
- CISA KEV Integration
- EPSS Integration
- Research Workspace
- Evidence Repository

### Success Criteria

- User authentication operational
- Intelligence feeds ingest successfully
- Dashboard functional
- Research workspace operational
- Evidence repository operational

---

# Phase 2 - Intelligence Engine

Status: Planned

## Objectives

Expand intelligence correlation and analyst workflows.

### Deliverables

- AI Assessments
- Asset Upload
- Asset Correlation
- CPE Matching
- Vendor Advisory Ingestion
- Threat Intelligence Enrichment
- Risk Scoring Engine

### Success Criteria

- Asset matching operational
- Risk scoring available
- AI assessment generation functional
- Threat enrichment available

---

# Phase 3 - Advanced Analysis

Status: Planned

## Objectives

Introduce historical analysis and advanced research capabilities.

### Deliverables

- TimeScope
- Historical Dashboard
- Local LLM Support
- Attack Path Mapping
- Exploit Intelligence Discovery
- Executive Reporting

### Success Criteria

- Historical snapshots available
- Analysts can replay decision history
- Local AI model integration operational
- Executive reporting available

---

# Long-Term Goals

- Multi-user deployments
- PostgreSQL support
- Advanced reporting
- Enterprise integrations
- Commercial product readiness

---

# Version 1.0.0

Also delivered ahead of the later phases: asset import and matching, CTEM findings with deadlines and close dates,
exceptions, SSVC, AI write-ups, TimeScope, scorecards, encrypted backup and restore, HTTPS.

Deferred from Phase 1: CVE.org integration and a research workspace. HTMX is not used.

Known limits: NVD scores are read from CVSS 3.1 only. The AI API key is stored unencrypted in the data folder.

---

# Completed Plan

In order:

1. **Fix manual finding creation** (done).
2. **User accounts:** delete an account (admin only, with confirmation; you cannot delete yourself; past records keep the username). (done)
3. **Users page redesign:** clean table, status and role badges, grouped actions, separate add-user panel. (done)
4. **Encrypted backup and restore:**
   - Security groundwork: CSRF protection, login lockout, password re-check on factory reset, local-only by default. (done)
   - Export (admin only): passphrase-encrypted with AES-256-GCM and scrypt; AI API keys excluded. (done)
   - Restore: verify, preview, confirm, safety copy, all or nothing; keeps current accounts by default. (done)
   - Offer a backup before factory reset (done). Later: scheduled backups, activity log, HTTPS before network use.
5. **SSVC (done),** based on CISA's decision tree:
   - Decision points: Exploitation, Automatable, Technical Impact, Mission and Well-being.
   - Outcomes: Track, Track*, Attend, Act.
   - Suggest values from KEV and CISA-published SSVC data where available; analyst confirms or overrides.
   - Mission and well-being setting per asset.
   - Store each decision with its inputs, author, date and reason (audit history).
   - Show and filter decisions on CVEs, Findings and the Dashboard; include in exports.
   - Tests for every branch of the tree, and a manual section for analysts.
6. **Review analyst permissions** (exception approval, AI settings, SSVC overrides).

Next ideas: search and filters on the SSVC list, archive without losing history, an AI second opinion on SSVC answers.
