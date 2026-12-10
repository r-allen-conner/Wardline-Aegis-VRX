# Wardline Aegis VRX API Design

## Purpose

This document defines the Phase 1 API architecture for Wardline Aegis VRX.

The API layer provides access to authentication, vulnerability intelligence, research operations, assessments, and evidence management.

---

# API Structure

```text
/api

/api/auth
/api/dashboard
/api/cves
/api/assessments
/api/evidence
```

---

# Authentication API

## POST /api/auth/login

Purpose:

Authenticate user.

Request:

```json
{
  "username": "analyst",
  "password": "password"
}
```

Response:

```json
{
  "status": "success"
}
```

---

## POST /api/auth/logout

Purpose:

End active session.

---

# Dashboard API

## GET /api/dashboard

Purpose:

Retrieve dashboard summary information.

Response:

```json
{
  "total_cves": 250,
  "critical": 12,
  "kev": 4
}
```

---

# CVE API

## GET /api/cves

Purpose:

Retrieve CVE listings.

---

## GET /api/cves/{cve_id}

Purpose:

Retrieve a specific CVE.

---

## POST /api/cves/import

Purpose:

Import CVE intelligence data.

Supported Sources:

- NVD
- CVE.org
- KEV
- EPSS

---

# Assessment API

## GET /api/assessments

Purpose:

Retrieve analyst assessments.

---

## POST /api/assessments

Purpose:

Create assessment.

Fields:

- cve_id
- risk_rating
- exploitability
- recommendation

---

## GET /api/assessments/{id}

Purpose:

Retrieve assessment details.

---

# Evidence API

## GET /api/evidence

Purpose:

List evidence records.

---

## POST /api/evidence/upload

Purpose:

Upload evidence files.

Supported Formats:

- PDF
- DOCX
- PNG
- JPG
- JSON

---

## GET /api/evidence/{id}

Purpose:

Retrieve specific evidence item.

---

# Security Controls

- Authenticated Sessions
- Password Hashing
- Role-Based Access Control
- Audit Logging

---

# Future APIs

Phase 2

- Assets
- Threat Intelligence
- Vendor Advisories
- AI Assessments

Phase 3

- TimeScope
- Historical Dashboard
- Attack Path Analysis
- Local LLM Integration
