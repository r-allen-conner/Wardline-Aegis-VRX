from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from app.models import Finding, ExceptionRequest, Assessment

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

    return {
        "open_findings": open_findings,
        "overdue": overdue,
        "critical_high": critical_high,
        "verified_closed": verified_closed,
        "pending_exceptions": pending_exceptions,
        "approved_exceptions": approved_exceptions,
        "assessments_this_week": assessments_this_week,
        "generated": now.strftime("%Y-%m-%d %H:%M UTC"),
    }
