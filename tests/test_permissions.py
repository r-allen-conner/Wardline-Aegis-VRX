"""Who may decide exceptions, whose name is recorded, and safe exports."""
import csv
import io

from fastapi.testclient import TestClient
from openpyxl import load_workbook
from passlib.context import CryptContext

from app.database import SessionLocal
from app.main import app
from app.models import Evidence, ExceptionRequest, User

PASSWORD = "test-password-123"


def client(name, role):
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == name).first():
            hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
            db.add(User(username=name, role=role, hashed_password=hashed))
            db.commit()
    c = TestClient(app, headers={"origin": "http://testserver"}, follow_redirects=False)
    assert c.post("/login", data={"username": name, "password": PASSWORD}).status_code == 303
    return c


def request_exception(c, rationale):
    c.post("/exceptions", data={"rationale": rationale, "created_by": "someone else"})
    with SessionLocal() as db:
        return db.query(ExceptionRequest).filter(ExceptionRequest.rationale == rationale).one()


def stored(ex_id):
    with SessionLocal() as db:
        return db.get(ExceptionRequest, ex_id)


def test_names_come_from_the_login():
    c = client("perm-analyst", "analyst")
    assert request_exception(c, "name check").created_by == "perm-analyst"
    assert 'name="created_by"' not in c.get("/exceptions").text


def test_only_admins_decide_and_only_once():
    analyst, admin = client("perm-analyst", "analyst"), client("perm-admin", "admin")
    ex = request_exception(analyst, "decision check")
    for action in ("approve", "deny"):
        assert analyst.post(f"/exceptions/{ex.id}/{action}").status_code == 403
        assert f"/exceptions/{ex.id}/{action}" not in analyst.get("/exceptions").text
        assert f"/exceptions/{ex.id}/{action}" in admin.get("/exceptions").text
    assert stored(ex.id).status == "Pending"
    admin.post(f"/exceptions/{ex.id}/approve")
    admin.post(f"/exceptions/{ex.id}/deny")
    assert (stored(ex.id).status, stored(ex.id).approved_by) == ("Approved", "perm-admin")
    assert f"/exceptions/{ex.id}/approve" not in admin.get("/exceptions").text


def test_exports_do_not_contain_formulas():
    c = client("perm-admin", "admin")
    bad = "=1+1"
    request_exception(c, bad)
    with SessionLocal() as db:
        db.add(Evidence(cve_id="CVE-2099-0002", note=bad, created_by=bad))
        db.commit()
    for url in ("/export/exceptions.csv", "/export/evidence?format=csv"):
        values = [v for row in csv.reader(io.StringIO(c.get(url).text)) for v in row]
        assert "'" + bad in values and bad not in values, url
    for url in ("/export/exceptions.xlsx", "/export/evidence?format=xlsx"):
        sheet = load_workbook(io.BytesIO(c.get(url).content)).active
        values = [v for row in sheet.iter_rows(values_only=True) for v in row]
        assert "'" + bad in values and bad not in values, url
