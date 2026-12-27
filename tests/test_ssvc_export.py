"""SSVC decisions download as CSV and Excel, following the current view."""
import csv
import io

from fastapi.testclient import TestClient
from openpyxl import load_workbook
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import SSVCDecision, User

PASSWORD = "test-password-123"


def test_export():
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
        db.add(User(username="export-user", role="analyst", hashed_password=hashed))
        for number in range(8):
            db.add(SSVCDecision(cve_id=f"OUT-{number}", exploitation="none", automatable="no",
                                impact="partial", mission="low", outcome="Track", reason="=1+1",
                                decided_by="t"))
        db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"}, follow_redirects=False)
    assert c.get("/ssvc/export").status_code == 303
    c.post("/login", data={"username": "export-user", "password": PASSWORD})

    rows = list(csv.DictReader(io.StringIO(c.get("/ssvc/export?format=csv&q=OUT-").text)))
    assert len(rows) == 8 and rows[0]["Reason"] == "'=1+1"
    sheet = load_workbook(io.BytesIO(c.get("/ssvc/export?format=xlsx&q=OUT-").content)).active
    assert sheet.max_row == 9
    assert len(c.get("/ssvc/export?format=csv&q=OUT-&archived=1").text.splitlines()) == 1
    assert "/ssvc/export?format=xlsx" in c.get("/ssvc").text
