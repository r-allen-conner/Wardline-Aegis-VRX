"""The Justification link fills in the CVE ID."""
from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import ExceptionRequest, Finding, User


def test_link_from_an_exception_fills_in_the_cve():
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash("test-password-123")
        db.add(User(username="just-admin", role="admin", hashed_password=hashed))
        finding = Finding(cve_id="CVE-2099-0200", severity="High")
        db.add(finding)
        db.flush()
        db.add(ExceptionRequest(finding_id=finding.id, rationale="linked only"))
        db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": "just-admin", "password": "test-password-123"})
    assert "cve_id=CVE-2099-0200&rationale=linked" in c.get("/exceptions").text
    page = c.get("/justification", params={"cve_id": "CVE-2099-0200"}).text
    assert 'value="CVE-2099-0200"' in page
