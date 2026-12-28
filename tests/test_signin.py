"""Sign-in, session and password rules."""
from fastapi.testclient import TestClient

from app import security
from app.database import SessionLocal
from app.main import app
from app.models import User
from app.shared import _hash_password, sessions

PASSWORD = "sign-in-pass-123"


def make(name):
    with SessionLocal() as db:
        if not db.query(User).filter(User.username == name).first():
            db.add(User(username=name, role="analyst", hashed_password=_hash_password(PASSWORD)))
            db.commit()


def client():
    return TestClient(app, headers={"origin": "http://testserver"}, follow_redirects=False)


def signed_in(name):
    make(name)
    c = client()
    assert c.post("/login", data={"username": name, "password": PASSWORD}).headers["location"] == "/"
    return c


def test_default_password_must_be_changed():
    with SessionLocal() as db:
        db.add(User(username="default_user", role="analyst", hashed_password=_hash_password("change-me-now")))
        db.commit()
    c = client()
    c.post("/login", data={"username": "default_user", "password": "change-me-now"})
    assert c.get("/cves").headers["location"].startswith("/settings/password")
    assert c.get("/settings/password").status_code == 200

    def change(new):
        c.post("/settings/password", data={"current": "change-me-now", "new_password": new, "confirm": new})

    change("change-me-now")
    assert c.get("/cves").status_code == 303
    change("a-much-better-pass")
    assert c.get("/cves").status_code == 200


def test_lockout_survives_a_restart():
    key = ("locked_user", "test")
    for _ in range(security.MAX_FAILS):
        security.failed(key)
    security._fails.clear()
    security._fails.update(security.load_fails())  # what a restart does
    assert security.locked(key)
    security.cleared(key)
    assert key not in security.load_fails()


def test_idle_and_old_sessions_end():
    for name, age in (("idle_user", (0, security.IDLE_SECONDS + 1)), ("old_user", (security.MAX_SECONDS + 1, 0))):
        c = signed_in(name)
        assert c.get("/cves").status_code == 200
        sid = c.cookies.get("session")
        start, last = security._seen[sid]
        security._seen[sid] = (start - age[0], last - age[1])
        assert c.get("/cves").status_code != 200
        assert sid not in sessions


def test_password_change_signs_out_other_sessions():
    first, second = signed_in("two_places"), signed_in("two_places")
    new = "another-pass-456"
    first.post("/settings/password", data={"current": PASSWORD, "new_password": new, "confirm": new})
    assert first.get("/cves").status_code == 200
    assert second.get("/cves").status_code != 200


def test_very_long_password_is_refused_not_crashed():
    make("long_user")
    r = client().post("/login", data={"username": "long_user", "password": "x" * 200})
    assert r.status_code == 303 and "error" in r.headers["location"]


def test_api_pages_are_off_and_download_needs_sign_in():
    c = client()
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404
    r = c.post("/ai/builder/download", data={"content": "x"})
    assert r.headers["location"] == "/login"
    assert c.get("/login").headers["x-frame-options"] == "DENY"
