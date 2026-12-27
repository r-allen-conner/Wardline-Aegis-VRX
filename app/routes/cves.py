"""Pages and actions: cves."""
from fastapi import APIRouter
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.shared import enrich_cve
from app.shared import find_matching_assets
import requests
from app.services.kev import refresh_kev
from app.database import get_db
from app.templating import templates
from urllib.parse import quote
from app.shared import require_auth
from app.services import ssvc_views

router = APIRouter()


@router.get("/cves", response_class=HTMLResponse)
def cves_list(request: Request, q: str = Query(""), msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    query = db.query(CVE).order_by(CVE.created_at.desc())
    if q:
        query = query.filter((CVE.cve_id.ilike(f"%{q}%")) | (CVE.description.ilike(f"%{q}%")))
    cves = query.limit(100).all()
    assets = db.query(Asset).all()

    matched = {}
    for c in cves:
        matches = find_matching_assets(c, assets)
        names = ", ".join(m.hostname or m.ip or "asset" for m in matches[:4])
        if len(matches) > 4:
            names += f" (+{len(matches)-4})"
        matched[c.cve_id] = names
    latest = ssvc_views.latest_decisions(db)
    return templates.TemplateResponse(request, "cves.html", {
        "cves": cves, "matched": matched, "latest": latest, "ssvc_cell": ssvc_views.cell,
        "q": q, "msg": msg, "error": error})


@router.post("/cves/add")
def cve_add(request: Request, cve_id: str = Form(...), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        return RedirectResponse("/cves?error=CVE+ID+must+start+with+CVE-", status_code=303)
    existing = db.query(CVE).filter(CVE.cve_id == cve_id).first()
    if existing:
        return RedirectResponse(f"/cves?error={quote(cve_id)}+already+exists", status_code=303)
    data = enrich_cve(cve_id)
    db.add(CVE(
        cve_id=cve_id,
        description=data["description"],
        cvss_score=data["cvss_score"],
        severity=data["severity"],
        published=data["published"],
        last_modified=data["last_modified"],
        kev=data["kev"],
        epss=data["epss"],
    ))
    db.commit()
    return RedirectResponse(f"/cves?msg={quote(cve_id)}+added+and+enriched", status_code=303)


@router.post("/cves/refresh-kev")
def cves_refresh_kev(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    try:
        message = "/cves?msg=" + quote(refresh_kev(db))
    except (requests.RequestException, ValueError, KeyError, TypeError):
        db.rollback()
        message = "/cves?error=" + quote("Could not read the CISA KEV catalog. Nothing was changed.")
    return RedirectResponse(message, status_code=303)


@router.get("/cves/delete/{cve_id}")
def delete_cve(request: Request, cve_id: str, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    c = db.query(CVE).filter(CVE.cve_id == cve_id).first()
    if c:
        db.delete(c)
        db.commit()
    return RedirectResponse("/cves?msg=CVE+deleted", status_code=303)


@router.post("/cves/delete-selected")
def delete_selected_cves(request: Request, ids: list[str] = Form([]), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if ids:
        db.query(CVE).filter(CVE.cve_id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/cves?msg=Selected+CVEs+deleted", status_code=303)
