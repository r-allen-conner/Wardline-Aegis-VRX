"""Refresh KEV updates flags and deadlines, and changes nothing if CISA cannot be read."""
from datetime import datetime, timedelta

import requests
from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import CVE, Finding, User
from app.services import kev

PASSWORD = "test-password-123"


def test_refresh_kev(monkeypatch):
    start = datetime(2026, 1, 1)
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
        db.add(User(username="kev-user", role="analyst", hashed_password=hashed))
        db.add_all([CVE(cve_id="CVE-2099-0400", kev=False), CVE(cve_id="CVE-2099-0401", kev=True)])
        finding = Finding(cve_id="CVE-2099-0400", severity="High", discovered_at=start,
                          due_date=start + timedelta(days=300))
        db.add(finding)
        db.commit()
        finding_id = finding.id
    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": "kev-user", "password": PASSWORD})

    def offline():
        raise requests.ConnectionError("no network")

    def flags():
        with SessionLocal() as db:
            return [db.query(CVE).filter(CVE.cve_id == f"CVE-2099-040{n}").one().kev for n in (0, 1)]

    monkeypatch.setattr(kev, "fetch_kev_ids", offline)
    assert "Nothing was changed" in c.post("/cves/refresh-kev").text
    assert flags() == [False, True]

    monkeypatch.setattr(kev, "fetch_kev_ids", lambda: {"CVE-2099-0400"})
    assert "1 newly listed" in c.post("/cves/refresh-kev").text
    assert flags() == [True, False]
    with SessionLocal() as db:
        updated = db.get(Finding, finding_id)
        assert updated.priority == "KEV+" and updated.due_date < start + timedelta(days=300)
    assert "Refresh KEV" in c.get("/cves").text
