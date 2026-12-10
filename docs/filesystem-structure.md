# Wardline Aegis VRX Filesystem Structure

## Purpose

This document defines the Phase 1 filesystem structure for Wardline Aegis VRX.

The structure is designed to support maintainability, modularity, low-memory deployment, and future expansion.

---

# Root Structure

```text
wardline-aegis-vrx/

├── app/
├── data/
├── exports/
├── imports/
├── logs/
├── tests/

├── docs/

├── requirements.txt
├── .env
├── .gitignore
├── README.md
```

---

# Application Structure

```text
app/

├── main.py

├── api/
│   ├── auth.py
│   ├── dashboard.py
│   ├── cve.py
│   ├── assessment.py
│   └── evidence.py

├── core/
│   ├── config.py
│   ├── security.py
│   └── logging.py

├── database/
│   ├── session.py
│   ├── base.py
│   └── init_db.py

├── models/
│   ├── user.py
│   ├── role.py
│   ├── cve.py
│   ├── assessment.py
│   ├── evidence.py
│   └── audit.py

├── services/
│   ├── nvd_service.py
│   ├── epss_service.py
│   ├── kev_service.py
│   ├── cve_service.py
│   └── report_service.py

├── templates/
│   ├── base.html
│   ├── dashboard.html
│   ├── login.html
│   ├── research.html
│   └── evidence.html

└── static/
    ├── css/
    ├── js/
    └── images/
```

---

# Data Directories

## imports/

Stores imported:

- CSV
- JSON
- XLSX
- XLS

files.

---

## exports/

Stores generated:

- CSV
- JSON
- DOCX
- PDF
- HTML

reports.

---

## data/

Stores:

- SQLite database files
- snapshots
- local datasets

---

## logs/

Stores:

- application logs
- audit exports
- troubleshooting logs

---

# Testing Structure

```text
tests/

├── test_auth.py
├── test_cve.py
├── test_dashboard.py
├── test_evidence.py
└── test_services.py
```

---

# Design Principles

- Simplicity
- Low Memory Utilization
- Security First
- Modular Design
- Maintainability
- Enterprise Scalability

---

# Future Expansion

Phase 2:

- assets/
- threat_intelligence/
- vendor_advisories/

Phase 3:

- timescope/
- attack_paths/
- ai/
- ollama/
