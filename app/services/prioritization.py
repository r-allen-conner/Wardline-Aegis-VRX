"""CTEM prioritization and SLA helpers."""
from datetime import datetime, timedelta
from typing import Optional

def calculate_priority(cve, asset=None) -> str:
    """Score using KEV, EPSS, CVSS, and asset criticality. Returns Critical/High/Medium/Low."""
    score = 0
    # KEV is a strong boost
    if getattr(cve, "kev", False):
        score += 40
    # EPSS
    epss = getattr(cve, "epss", 0) or 0
    if epss >= 0.5:
        score += 25
    elif epss >= 0.1:
        score += 15
    elif epss > 0:
        score += 5
    # CVSS
    cvss = getattr(cve, "cvss_score", 0) or 0
    if cvss >= 9.0:
        score += 25
    elif cvss >= 7.0:
        score += 15
    elif cvss >= 4.0:
        score += 5
    # Asset criticality multiplier
    crit = (getattr(asset, "criticality", "") or "").lower() if asset else ""
    if crit in ("critical", "high"):
        score = int(score * 1.4)
    elif crit == "medium":
        score = int(score * 1.15)
    # Map to label
    if score >= 70:
        return "Critical"
    if score >= 45:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"

def calculate_due_date(discovered_at: datetime, severity: str, asset_criticality: Optional[str] = None) -> datetime:
    """Configurable SLA days based on severity + asset criticality."""
    sev = (severity or "").lower()
    crit = (asset_criticality or "").lower()
    days = 30  # default
    if sev == "critical" and crit == "critical":
        days = 7
    elif sev == "critical" and crit in ("high", "medium"):
        days = 14
    elif sev == "critical":
        days = 21
    elif sev == "high" and crit in ("critical", "high"):
        days = 30
    elif sev == "high":
        days = 45
    elif sev == "medium":
        days = 60
    else:
        days = 90
    return discovered_at + timedelta(days=days)
