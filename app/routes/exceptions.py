"""Pages and actions: exceptions."""
from app.security import h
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
from app.shared import flash_html
from app.database import get_db
from html import escape as html_escape
from app.shared import nav_active
from urllib.parse import quote
from app.shared import require_auth
from app.shared import _admin_user
from datetime import timedelta

router = APIRouter()

BUTTON = "padding:0.35rem 0.7rem; font-size:0.78rem; border:none; border-radius:6px; color:#fff; cursor:pointer;"


def decide_buttons(ex, is_admin) -> str:
    """Approve and Deny, shown to admins while a request is still waiting."""
    if not is_admin or ex.status != "Pending":
        return ""
    return "".join(
        f'<form method="post" action="/exceptions/{ex.id}/{action}" style="display:inline; margin:0; padding:0; background:none; border:none; max-width:none;">'
        f'<button type="submit" style="{BUTTON} background:{colour};">{label}</button></form>'
        for action, label, colour in (("approve", "Approve", "#238636"), ("deny", "Deny", "#da3633")))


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
    findings = db.query(Finding).order_by(Finding.id.desc()).limit(50).all()
    finding_options = "".join(f'<option value="{f.id}">{h(f.cve_id)} — {h(f.asset.hostname if f.asset else "no asset")}</option>' for f in findings)
    rows = "".join(
        f'<tr>'
        f'<td><input type="checkbox" name="ids" value="{e.id}" form="bulk"></td>'
        f'<td>{h(e.cve_id or (e.finding.cve_id if e.finding else "-"))}</td>'
        f'<td>{h(e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else "-"))}</td>'
        f'<td>{h(e.status)}</td>'
        f'<td>{h(e.risk_owner or "-")}</td>'
        f'<td>{e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "-"}</td>'
        f'<td>{h(e.created_by or "-")}</td>'
        f'<td>{html_escape(e.approved_by or "-")}</td>'
        f'<td>'
        f'<div style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;">'
        f'{decide_buttons(e, is_admin)}'
        f'<a href="/exceptions/delete/{e.id}" style="color:#ff7b72; font-size:0.82rem; text-decoration:none; margin-left:0.25rem;" onclick="return confirm(\'Delete this exception?\')">Delete</a>'
        f'<a href="/justification?cve_id={quote(e.cve_id or "")}&rationale={quote(e.rationale or "")}&compensating_controls={quote(e.compensating_controls or "")}" style="color:#4d8eff; font-size:0.82rem; text-decoration:none; margin-left:0.35rem;">Justification</a>'
        f'</div>'
        f'</td>'
        f'</tr>'
        for e in items
    ) or "<tr><td colspan='9' class='muted' style='text-align:center;padding:2rem;'>No exception requests yet. Submit one when remediation is not feasible.</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Exceptions · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            * {{ box-sizing:border-box; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            .brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
            .container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
            table {{ border-collapse:collapse; width:100%; margin-top:0.5rem; font-size:0.9rem; }}
            th,td {{ border:1px solid var(--border); padding:0.75rem 0.9rem; }}
            th {{ background:var(--surface); color:var(--muted); font-size:0.8rem; text-transform:uppercase; }}
            form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
            input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
            button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
            .alert-success {{ background:rgba(46,160,67,0.12); border:1px solid rgba(46,160,67,0.4); color:#7ee787; padding:0.85rem; border-radius:8px; }}
            .alert-error {{ background:rgba(215,58,73,0.12); border:1px solid rgba(215,58,73,0.4); color:#ff7b72; padding:0.85rem; border-radius:8px; }}
            .muted {{ color:var(--muted); }}
        </style>
    </head>
    <body>
        <header>
    <link rel="stylesheet" href="/static/aegis-theme.css">
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/" class="{nav_active("/", request.url.path)}">Dashboard</a>
                <a href="/cves" class="{nav_active("/cves", request.url.path)}">CVEs</a>
                <a href="/assets" class="{nav_active("/assets", request.url.path)}">Assets</a>
                <a href="/evidence" class="{nav_active("/evidence", request.url.path)}">Evidence</a>
                <a href="/assessments" class="{nav_active("/assessments", request.url.path)}">Assessments</a>
                <a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
                <a href="/exceptions" class="{nav_active("/exceptions", request.url.path)}">Exceptions</a>
                <a href="/import">Import</a>
                
                <a href="/ai/builder">AI Builder</a>
                <a href="/scorecard" class="{nav_active("/scorecard", request.url.path)}">Scorecard</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/scoreboard/auto">Auto Scoreboard</a>
                <a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
                <a href="/logout">Logout</a>
            </nav>
        </header>
        <div class="container">
            <h1>Exception Requests</h1>
            <p><a class="btn btn-secondary" href="/export/exceptions.csv">Export CSV</a> <a class="btn btn-secondary" href="/export/exceptions.xlsx">Export Excel</a></p>
            {flash_html(msg, error)}
            <form method="post" action="/exceptions">
                <select name="finding_id">
                    <option value="">Link to existing Finding (optional)</option>
                    {finding_options}
                </select>
                <input name="cve_id" placeholder="CVE-YYYY-NNNN (if no finding)">
                <textarea name="rationale" rows="3" placeholder="Rationale (required)" required></textarea>
                <textarea name="compensating_controls" rows="2" placeholder="Compensating controls"></textarea>
                <input name="risk_owner" placeholder="Risk owner">
                <button type="submit">Submit Exception Request</button>
            </form>
            <form id="bulk" method="post" action="/exceptions/delete-selected" onsubmit="return confirm('Delete the selected exceptions?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;"></form>
            <table>
                <thead><tr><th></th><th>CVE</th><th>Asset</th><th>Status</th><th>Risk Owner</th><th>Expires</th><th>Created By</th><th>Decided By</th><th>Actions</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
            <button type="submit" form="bulk" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
        </div>
    </body>
    </html>
    """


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
