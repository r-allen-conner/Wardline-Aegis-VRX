"""Pages and actions: evidence."""
from fastapi import APIRouter
from app.models import CVE
from fastapi import Depends
from app.models import Evidence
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


@router.get("/evidence", response_class=HTMLResponse)
def evidence_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    notes = db.query(Evidence).order_by(Evidence.created_at.desc()).limit(50).all()
    return templates.TemplateResponse(request, "evidence.html", {
        "notes": notes, "msg": msg, "error": error})


@router.post("/evidence")
def evidence_create(request: Request, cve_id: str = Form(...), note: str = Form(...), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        return RedirectResponse("/evidence?error=CVE+ID+must+start+with+CVE-", status_code=303)
    if not db.query(CVE).filter(CVE.cve_id == cve_id).first():
        data = enrich_cve(cve_id)
        db.add(CVE(cve_id=cve_id, description=data["description"] or "Auto-created", kev=data["kev"], epss=data["epss"], cvss_score=data["cvss_score"], severity=data["severity"]))
    db.add(Evidence(cve_id=cve_id, note=note, created_by=require_auth(request)))
    db.commit()
    return RedirectResponse(f"/evidence?msg=Evidence+added+for+{quote(cve_id)}", status_code=303)


@router.get("/evidence/delete/{note_id}")
def delete_evidence(request: Request, note_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    n = db.query(Evidence).filter(Evidence.id == note_id).first()
    if n:
        db.delete(n)
        db.commit()
    return RedirectResponse("/evidence?msg=Evidence+deleted", status_code=303)


@router.post("/evidence/delete-selected")
def delete_selected_evidence(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Evidence).filter(Evidence.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/evidence?msg=Selected+evidence+deleted", status_code=303)
