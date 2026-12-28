"""Starts the app: setup, security and page registration."""
from app.database import Base
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pathlib import Path
from fastapi import Request
from fastapi.staticfiles import StaticFiles
from app.models import User
from app.shared import _admin_user
from app.database import engine
from app.database import get_db
from app.backup import install_backup
from app.nav import install_nav
from app.restore import install_restore
from app.security import install_security
from app.ssvc_page import install_ssvc
from app.ssvc_ai import install_ssvc_ai
from app.ssvc_assets import install_ssvc_assets
from app.ssvc_list import install_ssvc_list
import os
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text as sa_text
from app.shared import sessions
from app.routes import login, dashboard, cves, assets, evidence, assessments, exports, findings, exceptions, reports, settings, users, ai, imports

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
os.makedirs("data", exist_ok=True)
Base.metadata.create_all(bind=engine)

if "disabled" not in [c["name"] for c in sa_inspect(engine).get_columns("users")]:
    with engine.begin() as conn:
        conn.execute(sa_text("ALTER TABLE users ADD COLUMN disabled BOOLEAN NOT NULL DEFAULT FALSE"))
if "mission_impact" not in [c["name"] for c in sa_inspect(engine).get_columns("assets")]:
    with engine.begin() as conn:
        conn.execute(sa_text("ALTER TABLE assets ADD COLUMN mission_impact VARCHAR"))
finding_columns = [c["name"] for c in sa_inspect(engine).get_columns("findings")]
for column, kind in (("archived_at", "TIMESTAMP"), ("archived_by", "VARCHAR")):
    if column not in finding_columns:
        with engine.begin() as conn:
            conn.execute(sa_text(f"ALTER TABLE findings ADD COLUMN {column} {kind}"))

install_nav(app, sessions)

install_security(app, sessions)

@app.middleware("http")
async def admin_only_delete(request: Request, call_next):
    if "/delete" in request.url.path:
        username = sessions.get(request.cookies.get("session"))
        if username:
            db = next(get_db())
            try:
                user = db.query(User).filter(User.username == username).first()
                if not user or user.role != "admin":
                    return HTMLResponse("Only an admin can delete records.", status_code=403)
            finally:
                db.close()
    return await call_next(request)


# Pages (one file per area in app/routes)
app.include_router(login.router)
app.include_router(dashboard.router)
app.include_router(cves.router)
app.include_router(assets.router)
app.include_router(evidence.router)
app.include_router(assessments.router)
app.include_router(exports.router)
app.include_router(findings.router)
app.include_router(exceptions.router)
app.include_router(reports.router)
app.include_router(settings.router)
app.include_router(users.router)
app.include_router(ai.router)
app.include_router(imports.router)

install_backup(app, _admin_user, get_db, sessions)

install_restore(app, _admin_user, get_db, sessions)

install_ssvc(app, sessions, get_db)

install_ssvc_assets(app, _admin_user, get_db, sessions)

install_ssvc_list(app, _admin_user, get_db, sessions)

install_ssvc_ai(app, get_db, sessions)
