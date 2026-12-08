# Wardline Aegis VRX Database Schema

## Purpose

This document defines the initial Phase 1 SQLite database structure for Wardline Aegis VRX.

The Phase 1 schema focuses on vulnerability research, analyst workflows, authentication, and evidence management.

---

# Entity Relationship Overview

Role
|
v
User
|
v
Assessment
|
+----> CVE
|
+----> Research Note
|
+----> Evidence

Audit Event
|
+----> User

---

# Tables

## roles

Purpose:

User permission groups.

Fields:

- id
- name
- description

Examples:

- Administrator
- Analyst
- Reviewer

---

## users

Purpose:

Platform users.

Fields:

- id
- username
- email
- password_hash
- role_id
- created_at
- last_login

---

## cves

Purpose:

Stored vulnerability records.

Fields:

- id
- cve_id
- description
- cvss_score
- epss_score
- kev_status
- published_date
- modified_date

Example:

CVE-2026-12345

---

## assessments

Purpose:

Analyst vulnerability assessments.

Fields:

- id
- cve_id
- analyst_id
- risk_rating
- exploitability
- recommendation
- created_at

Example Ratings:

- Low
- Medium
- High
- Critical

---

## research_notes

Purpose:

Analyst findings.

Fields:

- id
- assessment_id
- analyst_id
- title
- note_text
- created_at

---

## evidence

Purpose:

Research evidence repository.

Fields:

- id
- assessment_id
- filename
- file_type
- file_path
- uploaded_by
- uploaded_at

---

## audit_events

Purpose:

Audit trail.

Fields:

- id
- user_id
- event_type
- event_description
- timestamp

---

# Phase 2 Planned Tables

- assets
- asset_snapshots
- cpes
- vendor_advisories
- threat_intelligence
- exploit_intelligence

---

# Phase 3 Planned Tables

- dashboard_snapshots
- timescope_states
- attack_paths
- risk_models
