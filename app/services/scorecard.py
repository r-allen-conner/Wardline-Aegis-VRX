from datetime import datetime, timedelta
from sqlalchemy import func
from sqlalchemy.orm import Session
from app.models import Finding, ExceptionRequest, Assessment
import httpx

def weekly_scorecard(db: Session) -> dict:
    now = datetime.utcnow()
    week_ago = now - timedelta(days=7)
    # anything not yet verified closed still counts, including In Progress
    unresolved = func.coalesce(Finding.status, "Open") != "Verified Closed"

    open_findings = db.query(Finding).filter(unresolved).count()
    overdue = db.query(Finding).filter(
        unresolved,
        Finding.due_date != None,
        Finding.due_date < now
    ).count()
    critical_high = db.query(Finding).filter(
        unresolved,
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
    # closed with no recorded date: we cannot tell if it was on time, so it is left out
    undated = db.query(Finding).filter(~unresolved, Finding.due_date != None, Finding.closed_at == None).count()
    closed_late = db.query(Finding).filter(~unresolved, Finding.closed_at > Finding.due_date).count()
    total_with_due = db.query(Finding).filter(Finding.due_date != None).count() - undated
    on_time = total_with_due - overdue - closed_late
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
        "closed_late": closed_late,
        "closed_undated": undated,
        "kev_newest": [{"cve": k.get("cveID"), "name": k.get("vulnerabilityName"), "date": k.get("dateAdded")} for k in kev_newest],
        "generated": now.strftime("%Y-%m-%d %H:%M UTC"),
    }
