from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.models import Finding, ExceptionRequest, Assessment
import httpx

def weekly_scorecard(db: Session) -> dict:
    now = datetime.utcnow()
    week_ago = now - timedelta(days=7)

    open_findings = db.query(Finding).filter(Finding.status == "Open").count()
    overdue = db.query(Finding).filter(
        Finding.status == "Open",
        Finding.due_date != None,
        Finding.due_date < now
    ).count()
    critical_high = db.query(Finding).filter(
        Finding.status == "Open",
        Finding.severity.in_(["Critical", "High"])
    ).count()
    verified_closed = db.query(Finding).filter(Finding.status == "Verified Closed").count()
    pending_exceptions = db.query(ExceptionRequest).filter(
        ExceptionRequest.status == "Pending"
    ).count()
    approved_exceptions = db.query(ExceptionRequest).filter(
        ExceptionRequest.status == "Approved"
    ).count()
    assessments_this_week = db.query(Assessment).filter(
        Assessment.created_at >= week_ago
    ).count()

    # SLA attainment (simple)
    total_with_due = db.query(Finding).filter(Finding.due_date != None).count()
    on_time = total_with_due - overdue
    sla_attainment = round((on_time / total_with_due * 100) if total_with_due else 100, 1)

    # Newest CISA KEV (top 5)
    kev_newest = []
    try:
        with httpx.Client(timeout=12.0) as client:
            r = client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities", [])
                kev_newest = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:5]
    except Exception:
        kev_newest = []

    return {
        "open_findings": open_findings,
        "overdue": overdue,
        "critical_high": critical_high,
        "verified_closed": verified_closed,
        "pending_exceptions": pending_exceptions,
        "approved_exceptions": approved_exceptions,
        "assessments_this_week": assessments_this_week,
        "sla_attainment": sla_attainment,
        "kev_newest": [{"cve": k.get("cveID"), "name": k.get("vulnerabilityName"), "date": k.get("dateAdded")} for k in kev_newest],
        "generated": now.strftime("%Y-%m-%d %H:%M UTC"),
    }
