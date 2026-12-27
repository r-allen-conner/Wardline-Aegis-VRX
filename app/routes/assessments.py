"""Pages and actions: assessments."""
from fastapi import APIRouter
from app.models import Assessment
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
from app.database import get_db
from app.templating import templates
from urllib.parse import quote
from app.shared import require_auth

router = APIRouter()


@router.get("/assessments", response_class=HTMLResponse)
def assessments_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Assessment).order_by(Assessment.created_at.desc()).limit(50).all()
    assets = db.query(Asset).order_by(Asset.hostname).all()
    return templates.TemplateResponse(request, "assessments.html", {
        "items": items, "assets": assets, "msg": msg, "error": error})


@router.post("/assessments")
def assessment_create(request: Request, cve_id: str = Form(...), risk_rating: str = Form(...), recommendation: str = Form(...), exploitability: str = Form(""), asset_id: str = Form(""), status: str = Form("Open"), decision: str = Form(""), compensating_controls: str = Form(""), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        return RedirectResponse("/assessments?error=CVE+ID+must+start+with+CVE-", status_code=303)
    if not db.query(CVE).filter(CVE.cve_id == cve_id).first():
        data = enrich_cve(cve_id)
        db.add(CVE(cve_id=cve_id, description=data["description"] or "Auto-created", kev=data["kev"], epss=data["epss"], cvss_score=data["cvss_score"], severity=data["severity"]))
    aid = int(asset_id) if asset_id.strip().isdigit() else None
    db.add(Assessment(cve_id=cve_id, asset_id=aid, risk_rating=risk_rating, recommendation=recommendation, exploitability=exploitability or None, status=status or "Open", decision=decision or None, compensating_controls=compensating_controls or None, created_by=require_auth(request)))
    db.commit()
    return RedirectResponse(f"/assessments?msg=Assessment+added+for+{quote(cve_id)}", status_code=303)


@router.get("/assessments/delete/{assessment_id}")
def delete_assessment(request: Request, assessment_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    a = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if a:
        db.delete(a)
        db.commit()
    return RedirectResponse("/assessments?msg=Assessment+deleted", status_code=303)


@router.post("/assessments/delete-selected")
def delete_selected_assessments(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Assessment).filter(Assessment.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assessments?msg=Selected+assessments+deleted", status_code=303)
