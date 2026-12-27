"""Safety net: pages load, and sign-in and admin rules hold."""
import re
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from passlib.context import CryptContext

from app.database import SessionLocal, engine
from app.main import app
from app.models import ExceptionRequest, User

PASSWORD = "test-password-123"
PAGES = sorted(p for p, v in app.openapi()["paths"].items()
               if "get" in v and p != "/logout" and "/delete" not in p)


def url(path):
    return re.sub(r"\{(\w+)\}", lambda m: "CVE-2024-0001" if m[1] == "cve_id" else "1", path)


@pytest.fixture(scope="module", autouse=True)
def data():
    assert "test.db" in str(engine.url), "refusing to test against real data"
    with SessionLocal() as db:
        hashed = CryptContext(schemes=["bcrypt"]).hash(PASSWORD)
        for name in ("admin", "analyst"):
            db.add(User(username=name, role=name, hashed_password=hashed))
        db.add(ExceptionRequest(rationale="test"))
        db.commit()


def client(name=None):
    c = TestClient(app, headers={"origin": "http://testserver"}, follow_redirects=False)
    if name:
        assert c.post("/login", data={"username": name, "password": PASSWORD}).status_code == 303
    return c


@pytest.mark.parametrize("name", ["admin", "analyst"])
def test_pages_do_not_crash(name):
    c = client(name)
    for path in PAGES:
        assert c.get(url(path)).status_code < 500, path


def test_signed_out_visitors_see_nothing():
    c = client()
    for path in PAGES:
        if path not in ("/login", "/health"):
            assert c.get(url(path)).status_code != 200, path


def test_only_admins_delete_or_manage_users():
    c = client("analyst")
    assert c.post("/exceptions/delete-selected", data={"ids": "1"}).status_code == 403
    assert c.post("/users/add", data={"username": "x", "password": PASSWORD, "role": "admin"}).status_code == 403


def test_approval_records_the_person():
    client("analyst").post("/exceptions/1/approve")
    with SessionLocal() as db:
        assert db.get(ExceptionRequest, 1).approved_by == "analyst"


def test_no_form_inside_another_form():
    class Forms(HTMLParser):
        depth = 0

        def handle_starttag(self, tag, attrs):
            if tag == "form":
                assert self.depth == 0, "a form is inside another form"
                self.depth = 1

        def handle_endtag(self, tag):
            if tag == "form":
                self.depth = 0

    c = client("admin")
    for path in PAGES:
        reply = c.get(url(path))
        if "text/html" in reply.headers.get("content-type", ""):
            Forms().feed(reply.text)
