"""Pages and actions: findings."""
from app.security import h
from fastapi import APIRouter
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from app.models import Finding
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.services.prioritization import calculate_priority
from app.shared import enrich_cve
from app.database import get_db
from app.templating import templates
from urllib.parse import quote
from app.shared import require_auth
from app.services import ssvc_views

router = APIRouter()


@router.get("/findings", response_class=HTMLResponse)
def findings_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Finding).order_by(Finding.discovered_at.desc()).limit(100).all()
    kev_ids = {c.cve_id for c in db.query(CVE).filter(CVE.kev == True).all()}
    latest = ssvc_views.latest_decisions(db)
    for f in items:
        f.is_kev = f.cve_id in kev_ids
        f.priority_info = calculate_priority(f)
    assets = db.query(Asset).order_by(Asset.hostname).all()
    return templates.TemplateResponse(request, "findings.html", {
        "items": items, "assets": assets, "latest": latest, "ssvc_cell": ssvc_views.cell, "msg": msg, "error": error})


@router.post("/findings")
def findings_create(
    request: Request,
    cve_id: str = Form(...),
    asset_id: str = Form(""),
    severity: str = Form(...),
    source: str = Form("Manual"),
    owner: str = Form(""),
    notes: str = Form(""),
    verification_method: str = Form(""),
    evidence_summary: str = Form(""),
    db: Session = Depends(get_db)
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_id = cve_id.strip().upper()
    if not cve_id.startswith("CVE-"):
        return RedirectResponse("/findings?error=" + quote("CVE ID must start with CVE-"), status_code=303)
    # Ensure CVE exists (enrich if needed)
    cve = db.query(CVE).filter(CVE.cve_id == cve_id).first()
    if not cve:
        data = enrich_cve(cve_id)
        cve = CVE(cve_id=cve_id, **data)
        db.add(cve)
        db.commit()
        db.refresh(cve)
    asset = None
    if asset_id and asset_id.isdigit():
        asset = db.query(Asset).filter(Asset.id == int(asset_id)).first()
    # Calculate priority and due date
    if severity not in ("Critical", "High", "Medium", "Low"):
        return RedirectResponse("/findings?error=" + quote("Choose a severity"), status_code=303)
    finding = Finding(
        cve_id=cve_id,
        asset_id=asset.id if asset else None,
        source=source,
        severity=severity,
        owner=owner or None,
        status="Open",
        notes=notes or None,
        created_by=require_auth(request),
        verification_method=verification_method or None,
        evidence_summary=evidence_summary or None
    )
    finding.is_kev = bool(cve.kev)
    info = calculate_priority(finding)
    finding.priority = info["kev_label"]
    finding.due_date = info["sla_due"]
    finding.sla_days = info["sla_days"]
    db.add(finding)
    db.commit()
    return RedirectResponse("/findings?msg=" + quote("Finding created"), status_code=303)


@router.get("/findings/{finding_id}/verify", response_class=HTMLResponse)
def findings_verify_form(request: Request, finding_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        return RedirectResponse("/findings?error=" + quote("Finding not found"), status_code=303)
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>Verify Finding</title>
    <style>
        body {{ font-family: system-ui; background:#0f1218; color:#e8eaed; margin:2rem; }}
        form {{ max-width:600px; background:#1a1f2a; padding:1.5rem; border-radius:10px; }}
        select, textarea {{ width:100%; padding:0.6rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid #2d3444; color:#e8eaed; }}
        button {{ padding:0.7rem 1.4rem; background:#4d8eff; color:#fff; border:none; border-radius:8px; }}
    </style></head>
    <body>
        <h2>Verify Finding {h(f.cve_id)}</h2>
        <form method="post" action="/findings/{f.id}/verify">
            <select name="verification_method">
                <option value="Tenable Rescan">Tenable Rescan</option>
                <option value="NodeZero Retest">NodeZero Retest</option>
                <option value="Compensating Control">Compensating Control</option>
                <option value="Other">Other</option>
            </select>
            <textarea name="evidence_summary" rows="3" placeholder="Evidence summary">{h(f.evidence_summary or "")}</textarea>
            <button type="submit">Mark as Verified</button>
        </form>
        <p><a href="/findings" style="color:#4d8eff;">Back to Findings</a></p>
    </body></html>
    """


@router.post("/findings/{finding_id}/verify")
def findings_verify(request: Request, finding_id: int, verification_method: str = Form(...), evidence_summary: str = Form(""), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if f:
        f.verification_method = verification_method
        f.evidence_summary = evidence_summary or None
        f.status = "Verified Closed"
        db.commit()
    return RedirectResponse("/findings?msg=" + quote("Finding verified"), status_code=303)


@router.get("/findings/delete/{finding_id}")
def delete_finding(request: Request, finding_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if f:
        db.delete(f)
        db.commit()
    return RedirectResponse("/findings?msg=Finding+deleted", status_code=303)


@router.post("/findings/delete-selected")
def delete_selected_findings(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if ids:
        db.query(Finding).filter(Finding.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/findings?msg=Selected+findings+deleted", status_code=303)
