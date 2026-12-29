from datetime import datetime, timedelta

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.database import Base
from app.models import Finding
from app.services import scorecard


def test_unresolved_findings_count_as_overdue(monkeypatch):
    def offline(*a, **k):
        raise OSError("offline")

    monkeypatch.setattr(scorecard.httpx, "Client", offline)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    past = datetime.utcnow() - timedelta(days=2)
    with Session(engine) as db:
        for status in ("Open", "In Progress", "Verified Closed"):
            db.add(Finding(cve_id="CVE-2099-1", severity="High", status=status, due_date=past))
        db.commit()
        data = scorecard.weekly_scorecard(db)
    assert data["overdue"] == 2 and data["open_findings"] == 2 and data["critical_high"] == 2
