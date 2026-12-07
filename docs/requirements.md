# Wardline Aegis VRX Requirements

## Purpose

Wardline Aegis VRX is an AI-powered vulnerability intelligence, exploitability research, threat context correlation, and risk assessment platform.

The platform is designed to help security teams determine the real-world impact of vulnerabilities within enterprise environments.

---

## Business Objectives

- Improve vulnerability prioritization
- Support risk-based decision making
- Reduce analyst research time
- Centralize vulnerability intelligence
- Provide evidence-backed recommendations
- Support executive reporting

---

## Functional Requirements

### Vulnerability Intelligence

The platform shall:

- Import CVE data
- Import CVSS data
- Import EPSS scores
- Import CISA KEV data
- Import vendor advisories
- Store historical vulnerability information

### Research Workspace

The platform shall:

- Allow analysts to research vulnerabilities
- Save analyst findings
- Store references and evidence
- Maintain research history
- Record assessment decisions

### Asset Correlation

The platform shall:

- Import asset inventories
- Match assets to vulnerable software
- Identify potentially affected systems
- Calculate exposure levels

### Reporting

The platform shall:

- Produce technical reports
- Produce executive summaries
- Export PDF reports
- Export DOCX reports
- Export CSV and JSON data

---

## Non-Functional Requirements

### Performance

- Operate on 4GB RAM
- Support Debian 12
- Support VMware deployment
- Support Docker deployment

### Security

- Role-based access control
- Password hashing
- Audit logging
- Session management
- No plaintext credential storage

### Usability

- Light theme
- Dark theme
- Responsive interface
- Simple analyst workflow

---

## Future Capabilities

- TimeScope Historical Analysis
- Local LLM Integration
- Attack Path Mapping
- Exploit Intelligence Discovery
- Advanced Risk Analytics
