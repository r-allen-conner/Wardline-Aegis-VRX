"""Typed text must show as text on every page, never run as page code."""
import re

from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import CVE, Assessment, Asset, Evidence, ExceptionRequest, Finding, SSVCDecision, User

BAD = "\"'><script>bad()</script>"
CVE_ID = "CVE-2099-0001"


def test_hostile_text_is_never_run():
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash("test-password-123")
        db.add(User(username="safety-admin", role="admin", hashed_password=hashed))
        db.add(CVE(cve_id=CVE_ID, description=BAD, severity=BAD))
        asset = Asset(hostname=BAD, ip=BAD, os=BAD, owner=BAD, criticality=BAD, source=BAD)
        db.add(asset)
        db.flush()
        finding = Finding(cve_id=CVE_ID, asset_id=asset.id, severity=BAD, owner=BAD, source=BAD,
                          status=BAD, verification_method=BAD, evidence_summary=BAD)
        db.add(finding)
        db.flush()
        db.add(Evidence(cve_id=CVE_ID, note=BAD, created_by=BAD))
        db.add(Assessment(cve_id=CVE_ID, risk_rating=BAD, recommendation=BAD, status=BAD,
                          decision=BAD, created_by=BAD))
        db.add(ExceptionRequest(cve_id=CVE_ID, finding_id=finding.id, asset_id=asset.id, rationale=BAD,
                                compensating_controls=BAD, risk_owner=BAD, status=BAD,
                                created_by=BAD, approved_by=BAD))
        db.add(SSVCDecision(cve_id=CVE_ID, exploitation="none", automatable="no", impact="partial",
                            mission="low", outcome="Track", reason=BAD, decided_by=BAD))
        db.commit()
        finding_id = finding.id

    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": "safety-admin", "password": "test-password-123"})
    words = ("q", "msg", "error", "start", "end", "cve", "cve_id", "rationale", "compensating_controls")
    query = dict.fromkeys(words, BAD)
    for path, methods in app.openapi()["paths"].items():
        if "get" not in methods or "/delete" in path or path == "/logout":
            continue
        url = re.sub(r"\{(\w+)\}", lambda m: CVE_ID if m[1] == "cve_id" else str(finding_id), path)
        reply = c.get(url, params=query)
        assert reply.status_code < 500, path
        if "text/html" in reply.headers.get("content-type", ""):
            assert "<script>bad" not in reply.text, path
    reply = c.post("/justification/generate", data={"cve_id": BAD, "rationale": BAD,
                                                    "compensating_controls": BAD})
    assert "<script>bad" not in reply.text


def test_cve_page_shows_no_page_code_and_search_works():
    with SessionLocal() as db:
        db.add(CVE(cve_id="CVE-2099-0100", description="Sales & Marketing portal"))
        db.add(Asset(hostname="portal", os="windows"))
        db.add(CVE(cve_id="CVE-2099-0101", description="windows portal flaw"))
        db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"})
    c.post("/login", data={"username": "safety-admin", "password": "test-password-123"})
    assert "&lt;span" not in c.get("/cves").text
    assert "CVE-2099-0100" in c.get("/cves", params={"q": "Sales & Marketing"}).text
