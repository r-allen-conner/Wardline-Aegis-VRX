"""Pages and actions: exceptions."""
from fastapi import APIRouter
from fastapi import Depends
from app.models import ExceptionRequest
from app.models import Finding
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from datetime import datetime
from app.database import get_db
from app.templating import templates
from urllib.parse import quote
from app.shared import require_auth
from app.shared import _admin_user
from datetime import timedelta

router = APIRouter()

def decide(request, ex_id, db, status):
    """Record one decision. Returns the request, or a reply that explains the refusal."""
    me = _admin_user(request, db)
    if not me:
        return None, HTMLResponse("Only an admin can approve or deny exceptions.", status_code=403)
    ex = db.query(ExceptionRequest).filter(ExceptionRequest.id == ex_id).first()
    if not ex or ex.status != "Pending":
        return None, RedirectResponse("/exceptions?error=" + quote("That request is already decided."), status_code=303)
    ex.status, ex.approved_by, ex.approved_at = status, me.username, datetime.utcnow()
    return ex, None


@router.get("/exceptions", response_class=HTMLResponse)
def exceptions_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    is_admin = bool(_admin_user(request, db))
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).limit(100).all()
    findings = db.query(Finding).filter(Finding.archived_at.is_(None)).order_by(Finding.id.desc()).limit(50).all()
    return templates.TemplateResponse(request, "exceptions.html", {
        "items": items, "findings": findings, "is_admin": is_admin, "msg": msg, "error": error})


@router.post("/exceptions")
def exceptions_create(
    request: Request,
    finding_id: str = Form(""),
    cve_id: str = Form(""),
    rationale: str = Form(...),
    compensating_controls: str = Form(""),
    risk_owner: str = Form(""),
    db: Session = Depends(get_db)
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not rationale.strip():
        return RedirectResponse("/exceptions?error=" + quote("Rationale is required"), status_code=303)
    finding = None
    if finding_id and finding_id.isdigit():
        finding = db.query(Finding).filter(Finding.id == int(finding_id)).first()
    ex = ExceptionRequest(
        finding_id=finding.id if finding else None,
        cve_id=cve_id.strip().upper() if cve_id else (finding.cve_id if finding else None),
        asset_id=finding.asset_id if finding else None,
        rationale=rationale.strip(),
        compensating_controls=compensating_controls or None,
        risk_owner=risk_owner or None,
        status="Pending",
        created_by=require_auth(request)
    )
    db.add(ex)
    db.commit()
    return RedirectResponse("/exceptions?msg=" + quote("Exception request submitted"), status_code=303)


@router.post("/exceptions/{ex_id}/approve")
def exceptions_approve(request: Request, ex_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    ex, refusal = decide(request, ex_id, db, "Approved")
    if ex:
        if not ex.expiration_date:
            ex.expiration_date = datetime.utcnow() + timedelta(days=90)
        db.commit()
    return refusal or RedirectResponse("/exceptions?msg=" + quote("Exception approved"), status_code=303)


@router.post("/exceptions/{ex_id}/deny")
def exceptions_deny(request: Request, ex_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    ex, refusal = decide(request, ex_id, db, "Rejected")
    if ex:
        db.commit()
    return refusal or RedirectResponse("/exceptions?msg=" + quote("Exception denied"), status_code=303)


@router.get("/exceptions/delete/{exception_id}")
def delete_exception(request: Request, exception_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    e = db.query(ExceptionRequest).filter(ExceptionRequest.id == exception_id).first()
    if e:
        db.delete(e)
        db.commit()
    return RedirectResponse("/exceptions?msg=Exception+deleted", status_code=303)


@router.post("/exceptions/delete-selected")
def delete_selected_exceptions(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(ExceptionRequest).filter(ExceptionRequest.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/exceptions?msg=Selected+exceptions+deleted", status_code=303)
