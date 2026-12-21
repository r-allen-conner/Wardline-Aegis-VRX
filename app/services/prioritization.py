from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.models import Finding

def calculate_priority(finding: Finding) -> dict:
    """Simple priority score and SLA based on severity and KEV status."""
    base = {"Critical": 90, "High": 70, "Medium": 40, "Low": 10}.get(finding.severity or "Low", 10)
    kev_boost = 15 if getattr(finding, "is_kev", False) else 0
    score = min(100, base + kev_boost)

    sla_days = {"Critical": 7, "High": 14, "Medium": 30, "Low": 90}.get(finding.severity or "Low", 90)
    due = (finding.discovered_at or datetime.utcnow()) + timedelta(days=sla_days)

    now = datetime.utcnow()
    if now > due:
        sla_status = "Overdue"
    elif (due - now).days <= 3:
        sla_status = "At Risk"
    else:
        sla_status = "On Track"

    return {
        "priority_score": score,
        "sla_due": due,
        "sla_status": sla_status,
        "sla_days": sla_days,
    }

def apply_prioritization(db: Session):
    """Recalculate priority for all open findings (idempotent)."""
    findings = db.query(Finding).filter(Finding.status != "Closed").all()
    for f in findings:
        p = calculate_priority(f)
        # Store in a simple way if columns exist; otherwise just return for display
        # For Phase 1 we keep it computed on the fly
    return len(findings)
