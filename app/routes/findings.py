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
from app.shared import flash_html
from app.database import get_db
from app.shared import nav_active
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
    asset_options = "".join(f'<option value="{a.id}">{h(a.hostname or a.ip or a.id)}</option>' for a in assets)
    rows = "".join(
        f'<tr><td><input type="checkbox" name="ids" value="{f.id}"></td>'
        f'<td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{h(f.cve_id)}" target="_blank">{h(f.cve_id)}</a></td>'
        f'<td>{h(f.asset.hostname if f.asset else "-")}</td>'
        f'<td>{h(f.severity or "-")}</td>'
        f'<td><b>{f.priority_info["kev_label"]}</b></td><td>{ssvc_views.cell(latest, f.cve_id)}</td><td>{f.priority_info["sla_status"]}</td>'
        f'<td>{h(f.status or "Open")}</td>'
        f'<td>{h(f.owner or "-")}</td>'
        f'<td>{f.due_date.strftime("%Y-%m-%d") if f.due_date else "-"}</td>'
        f'<td>{h(f.source or "Manual")}</td>'
        f'<td>{h(f.verification_method or "-")}</td>'
        f'<td>{h((f.evidence_summary or "-")[:40])}</td>'
        f'<td><a href="/ai/exploitability/{h(f.cve_id)}" style="color:var(--accent);">Assess</a> · <a href="/ai/writeup/{f.id}" style="color:var(--accent);">Write-up</a> · <a href="/findings/{f.id}/verify" style="color:var(--accent);">Verify</a> · <a href="/findings/delete/{f.id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this finding?\')">Delete</a></td>'
        f'</tr>'
        for f in items
    ) or "<tr><td colspan='11' class='muted' style='text-align:center;padding:2rem;'>No findings yet. Create one above to start tracking.</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Findings · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            * {{ box-sizing:border-box; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            .brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
            nav a:hover {{ color:var(--text); }}
            .container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
            h1 {{ margin:0 0 1.25rem; font-size:1.4rem; }}
            table {{ border-collapse:collapse; width:100%; margin-top:0.5rem; font-size:0.9rem; }}
            th,td {{ border:1px solid var(--border); padding:0.75rem 0.9rem; }}
            th {{ background:var(--surface); font-weight:600; color:var(--muted); font-size:0.8rem; text-transform:uppercase; }}
            .cve-link {{ color:var(--accent); text-decoration:none; }}
            form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
            input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
            button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
            .alert {{ padding:0.85rem 1.1rem; border-radius:8px; margin:1rem 0; }}
            .alert-success {{ background:rgba(46,160,67,0.12); border:1px solid rgba(46,160,67,0.4); color:#7ee787; }}
            .alert-error {{ background:rgba(215,58,73,0.12); border:1px solid rgba(215,58,73,0.4); color:#ff7b72; }}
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
            <h1>Findings (CTEM)</h1>
            {flash_html(msg, error)}
            <form method="post" action="/findings">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required>
                <select name="asset_id">
                    <option value="">Link to Asset (optional)</option>
                    {asset_options}
                </select>
                <select name="severity" required>
                    <option value="">Severity</option>
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                </select>
                <select name="source">
                    <option value="Manual">Manual</option>
                    <option value="Tenable">Tenable</option>
                    <option value="NodeZero">NodeZero</option>
                    <option value="Qualys">Qualys</option>
                    <option value="Other">Other</option>
                </select>
                <input name="owner" placeholder="Owner">
                <textarea name="notes" rows="2" placeholder="Notes (optional)"></textarea>
                <input name="created_by" placeholder="Created by" required>
                <select name="verification_method">
                    <option value="">Verification method (optional)</option>
                    <option value="Tenable Rescan">Tenable Rescan</option>
                    <option value="NodeZero Retest">NodeZero Retest</option>
                    <option value="Compensating Control">Compensating Control</option>
                    <option value="Other">Other</option>
                </select>
                <textarea name="evidence_summary" rows="2" placeholder="Evidence summary (optional)"></textarea>
                <button type="submit">Add Finding</button>
            </form>
            <form method="post" action="/findings/delete-selected" onsubmit="return confirm('Delete the selected findings?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;">
            <table>
                <thead>
                    <tr><th></th><th>CVE</th><th>Asset</th><th>Severity</th><th>KEV</th><th>SSVC</th><th>SLA</th><th>Status</th><th>Owner</th><th>Due Date</th><th>Source</th><th>Verification</th><th>Evidence</th><th>Action</th></tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
            <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
            </form>
        </div>
    </body>
    </html>
    """


@router.post("/findings")
def findings_create(
    request: Request,
    cve_id: str = Form(...),
    asset_id: str = Form(""),
    severity: str = Form(...),
    source: str = Form("Manual"),
    owner: str = Form(""),
    notes: str = Form(""),
    created_by: str = Form(...),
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
        created_by=created_by,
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
