"""Pages and actions: assessments."""
from app.security import h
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
from app.shared import flash_html
from app.database import get_db
from app.shared import nav_active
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
    asset_options = "".join(f'<option value="{a.id}">{h(a.hostname or a.ip or a.id)} ({h(a.ip or "-")})</option>' for a in assets)
    rows = "".join(
        f'<tr><td><input type="checkbox" name="ids" value="{a.id}"></td><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{h(a.cve_id)}" target="_blank">{h(a.cve_id)}</a></td><td>{h(a.risk_rating)}</td><td>{h(a.status or "Open")}</td><td>{h(a.decision or "-")}</td><td>{h(a.recommendation[:100])}</td><td>{h(a.created_by or "-")}</td><td>{a.created_at}</td><td><a href="/assessments/delete/{a.id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this assessment?\')">Delete</a></td></tr>'
        for a in items
    ) or "<tr><td colspan='7' class='muted'>No assessments yet</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Assessments · Wardline Aegis VRX</title>
        <style>
            :root {{
                --bg: #0f1218;
                --surface: #1a1f2a;
                --border: #2d3444;
                --text: #e8eaed;
                --muted: #9aa3b5;
                --accent: #4d8eff;
            }}
            * {{ box-sizing: border-box; }}
            body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); }}
            header {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 0.85rem 2rem; display: flex; justify-content: space-between; }}
            .brand h1 {{ margin: 0; font-size: 1.25rem; font-weight: 650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color: var(--muted); text-decoration: none; margin-left: 1.75rem; font-size: 0.92rem; }}
            nav a:hover {{ color: var(--text); }}
            .container {{ max-width: 1200px; margin: 0 auto; padding: 2rem 1.5rem 4rem; }}
            h1 {{ margin: 0 0 1.25rem; font-size: 1.4rem; font-weight: 600; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 0.5rem; font-size: 0.9rem; }}
            th, td {{ border: 1px solid var(--border); padding: 0.75rem 0.9rem; }}
            th {{ background: var(--surface); font-weight: 600; color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; }}
            tr:hover td {{ background: rgba(77, 142, 255, 0.04); }}
            .cve-link {{ color: var(--accent); text-decoration: none; }}
            form {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.5rem; margin: 1.5rem 0; max-width: 640px; }}
            input, textarea, select {{
                width: 100%;
                padding: 0.7rem 0.9rem;
                margin: 0.4rem 0 0.8rem;
                background: #12161e;
                border: 1px solid var(--border);
                border-radius: 8px;
                color: var(--text);
                font-size: 0.92rem;
            }}
            input:focus, textarea:focus, select:focus {{ outline: none; border-color: var(--accent); }}
            button {{ padding: 0.7rem 1.4rem; background: var(--accent); color: #fff; border: none; border-radius: 8px; font-weight: 600; cursor: pointer; }}
            button:hover {{ background: #3a7aed; }}
            .export-links {{ text-align: right; margin: 0.75rem 0; }}
            .export-links a {{ color: var(--accent); margin-left: 1.25rem; text-decoration: none; font-size: 0.9rem; }}
            .alert {{ padding: 0.85rem 1.1rem; border-radius: 8px; margin: 1rem 0 1.5rem; font-size: 0.92rem; }}
            .alert-success {{ background: rgba(46, 160, 67, 0.12); border: 1px solid rgba(46, 160, 67, 0.4); color: #7ee787; }}
            .alert-error {{ background: rgba(215, 58, 73, 0.12); border: 1px solid rgba(215, 58, 73, 0.4); color: #ff7b72; }}
            .muted {{ color: var(--muted); }}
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
            <h1>Risk Assessments</h1>
            {flash_html(msg, error)}
            <form method="post" action="/assessments">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required>
                <select name="asset_id">
                    <option value="">Link to Asset (optional)</option>
                    {asset_options}
                </select>
                <select name="risk_rating" required>
                    <option value="">Risk Rating</option>
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                </select>
                <select name="status">
                    <option value="Open">Open</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Closed">Closed</option>
                    <option value="Accepted">Accepted</option>
                </select>
                <input name="decision" placeholder="Decision (Mitigate / Accept / False Positive)">
                <textarea name="recommendation" rows="3" placeholder="Recommendation" required></textarea>
                <textarea name="compensating_controls" rows="2" placeholder="Compensating controls (optional)"></textarea>
                <input name="exploitability" placeholder="Exploitability (optional)">
                <input name="created_by" placeholder="Analyst name" required>
                <button type="submit">Add Assessment</button>
            </form>
            <div class="export-links">
                <a href="/export/assessments?format=csv">Export CSV</a>
                <a href="/export/assessments?format=xlsx">Export XLSX</a>
            </div>
            <form method="post" action="/assessments/delete-selected" onsubmit="return confirm('Delete the selected assessments?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;">
            <table>
                <tr>
                    <th></th><th>CVE</th><th>Risk</th><th>Status</th><th>Decision</th><th>Recommendation</th><th>Analyst</th><th>When</th><th>Action</th>
                </tr>
                {rows}
            </table>
            <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
            </form>
        </div>
    </body>
    </html>
    """


@router.post("/assessments")
def assessment_create(request: Request, cve_id: str = Form(...), risk_rating: str = Form(...), recommendation: str = Form(...), exploitability: str = Form(""), created_by: str = Form(...), asset_id: str = Form(""), status: str = Form("Open"), decision: str = Form(""), compensating_controls: str = Form(""), db: Session = Depends(get_db)):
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
    db.add(Assessment(cve_id=cve_id, asset_id=aid, risk_rating=risk_rating, recommendation=recommendation, exploitability=exploitability or None, status=status or "Open", decision=decision or None, compensating_controls=compensating_controls or None, created_by=created_by))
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
