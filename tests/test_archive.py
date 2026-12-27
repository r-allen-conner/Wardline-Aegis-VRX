"""Verified Closed findings can be archived and restored without losing anything."""
from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import Finding, User

PASSWORD = "test-password-123"


def client(name, role):
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == name).first():
            hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
            db.add(User(username=name, role=role, hashed_password=hashed))
            db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": name, "password": PASSWORD})
    return c


def test_archive_and_restore():
    with SessionLocal() as db:
        closed = Finding(cve_id="CVE-2099-0300", severity="High", status="Verified Closed")
        still_open = Finding(cve_id="CVE-2099-0301", severity="High")
        db.add_all([closed, still_open])
        db.commit()
        closed_id, open_id = closed.id, still_open.id
    admin, analyst = client("arch-admin", "admin"), client("arch-analyst", "analyst")

    assert analyst.post(f"/findings/{closed_id}/archive").status_code == 403
    admin.post(f"/findings/{open_id}/archive")
    admin.post("/findings/archive-closed")

    current = admin.get("/findings").text
    assert "CVE-2099-0300" not in current and "CVE-2099-0301" in current
    assert "CVE-2099-0300" in analyst.get("/findings?archived=1").text
    with SessionLocal() as db:
        assert db.get(Finding, closed_id).archived_by == "arch-admin"
        assert db.get(Finding, open_id).archived_at is None

    admin.post(f"/findings/{closed_id}/restore")
    assert "CVE-2099-0300" in admin.get("/findings").text
