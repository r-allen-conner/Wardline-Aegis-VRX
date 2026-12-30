"""A finding closed after its deadline must not count as meeting SLA."""
from datetime import datetime, timedelta

from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal, engine
from app.main import app
from app.models import Finding, User
from app.services import scorecard
from app.services.prioritization import calculate_priority


def test_late_closures_miss_sla(monkeypatch):
    def offline(*a, **k):
        raise OSError("offline")

    monkeypatch.setattr(scorecard.httpx, "Client", offline)
    assert "test.db" in str(engine.url), "refusing to test against real data"
    now = datetime.utcnow()
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == "closer").first():
            db.add(User(username="closer", role="analyst",
                        hashed_password=CryptContext(schemes=["bcrypt"]).hash("test-password-123")))
        before = scorecard.weekly_scorecard(db)
        late = Finding(cve_id="CVE-2099-7", severity="High", status="Open", due_date=now - timedelta(days=2))
        early = Finding(cve_id="CVE-2099-8", severity="High", status="Open", due_date=now + timedelta(days=9))
        old = Finding(cve_id="CVE-2099-9", severity="High", status="Verified Closed", due_date=now - timedelta(days=2))
        db.add_all([late, early, old])
        db.commit()
        ids = late.id, early.id, old.id

    client = TestClient(app, headers={"origin": "http://testserver"}, follow_redirects=False)
    client.post("/login", data={"username": "closer", "password": "test-password-123"})
    for finding_id in ids:
        client.post(f"/findings/{finding_id}/verify", data={"verification_method": "Other"})

    with SessionLocal() as db:
        late, early, old = (db.get(Finding, i) for i in ids)
        assert old.closed_at is None  # an older record is not given today's date
        assert calculate_priority(late)["sla_status"] == "Closed Late"
        assert calculate_priority(early)["sla_status"] == "Closed"
        first = late.closed_at
        after = scorecard.weekly_scorecard(db)
        assert after["closed_late"] == before["closed_late"] + 1
        assert after["closed_undated"] == before["closed_undated"] + 1
    client.post(f"/findings/{ids[0]}/verify", data={"verification_method": "Other"})
    with SessionLocal() as db:
        assert db.get(Finding, ids[0]).closed_at == first
        for i in ids:
            db.delete(db.get(Finding, i))
        db.commit()
