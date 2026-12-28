"""Pages and actions: dashboard."""
from fastapi import APIRouter
from app.models import Assessment
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from app.models import Evidence
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from app import feeds
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.database import get_db
from app.templating import templates
from app.security import safe_link
from app.shared import require_auth
from app.services import ssvc_views

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def root(request: Request, refresh: bool = False, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    briefing, news, checked = feeds.latest(force=refresh)
    cve_count = db.query(CVE).count()
    evidence_count = db.query(Evidence).count()
    assessment_count = db.query(Assessment).count()
    asset_count = db.query(Asset).count()

    return templates.TemplateResponse(request, "dashboard.html", {
        "updated": checked, "safe_link": safe_link,
        "cve_count": cve_count, "asset_count": asset_count, "evidence_count": evidence_count,
        "assessment_count": assessment_count, "ssvc_cards": ssvc_views.dashboard_cards(db),
        "briefing": briefing, "news": news})


@router.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
