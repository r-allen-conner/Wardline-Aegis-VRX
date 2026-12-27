"""Only an admin can permanently delete, and only an archived SSVC entry."""
from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import SSVCArchive, SSVCDecision, User

PASSWORD = "test-password-123"


def client(name, role):
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
        db.add(User(username=name, role=role, hashed_password=hashed))
        db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": name, "password": PASSWORD})
    return c


def count(cve):
    with SessionLocal() as db:
        return db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).count()


def test_permanent_delete():
    with SessionLocal() as db:
        for cve in ("GONE-1", "GONE-1", "KEEP-1"):
            db.add(SSVCDecision(cve_id=cve, exploitation="none", automatable="no", impact="partial",
                                mission="low", outcome="Track", reason="test", decided_by="t"))
        db.commit()
    admin, analyst = client("del-admin", "admin"), client("del-analyst", "analyst")

    admin.post("/ssvc/delete-forever", data={"cve": "GONE-1"})
    assert count("GONE-1") == 2  # not archived yet

    admin.post("/ssvc/archive", data={"cve": "GONE-1"})
    assert analyst.post("/ssvc/delete-forever", data={"cve": "GONE-1"}).status_code == 403
    assert "Delete permanently" not in analyst.get("/ssvc?archived=1").text
    assert "Delete permanently" in admin.get("/ssvc?archived=1").text
    assert "Delete permanently" not in admin.get("/ssvc").text

    admin.post("/ssvc/delete-forever", data={"cve": "GONE-1"})
    assert count("GONE-1") == 0 and count("KEEP-1") == 1
    with SessionLocal() as db:
        assert not db.query(SSVCArchive).filter(SSVCArchive.cve_id == "GONE-1").count()
