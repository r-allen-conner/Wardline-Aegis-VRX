# Wardline Aegis VRX Domain Model

## Purpose

The domain model defines the primary business entities that exist within the Wardline Aegis VRX platform.

This document is used to identify the major system concepts before database schema design begins.

---

## User Management

### User

Represents a person using the platform.

### Role

Defines permissions and capabilities assigned to users.

---

## Asset Management

### Asset

Represents a managed system, device, application, server, or resource.

### Asset Snapshot

Represents the historical state of an asset at a specific point in time.

---

## Vulnerability Intelligence

### CVE

Represents a Common Vulnerabilities and Exposures record.

### CPE

Represents a Common Platform Enumeration record.

### CWE

Represents a Common Weakness Enumeration record.

### EPSS Record

Represents predicted exploit probability information.

### KEV Record

Represents CISA Known Exploited Vulnerabilities status information.

### Vendor Advisory

Represents vendor-published vulnerability guidance and remediation information.

---

## Threat Intelligence

### Threat Intelligence

Represents collected intelligence relevant to a vulnerability.

### Exploit Intelligence

Represents proof-of-concept, exploit, weaponization, or exploitation information.

---

## Research Operations

### Research Case

Represents a vulnerability investigation.

### Research Note

Represents analyst findings and observations.

### Assessment

Represents vulnerability analysis results.

### Risk Decision

Represents analyst recommendations and final risk determinations.

### Evidence

Represents supporting files, references, screenshots, or research artifacts.

---

## Historical Analysis

### Dashboard Snapshot

Represents a preserved view of platform state for TimeScope.

### Audit Event

Represents a recorded user or system action.

---

## Future Review

This domain model will be expanded before final database schema design begins.
