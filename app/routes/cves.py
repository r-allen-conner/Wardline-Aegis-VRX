"""Pages and actions: cves."""
from app.security import h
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
from app.shared import flash_html
from app.database import get_db
from app.shared import nav_active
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
        query = query.filter((CVE.cve_id.ilike(f"%{h(q)}%")) | (CVE.description.ilike(f"%{h(q)}%")))
    cves = query.limit(100).all()
    assets = db.query(Asset).all()

    rows = ""
    latest = ssvc_views.latest_decisions(db)
    for c in cves:
        matches = find_matching_assets(c, assets)
        if matches:
            match_text = ", ".join([m.hostname or m.ip or "asset" for m in matches[:4]])
            if len(matches) > 4:
                match_text += f" (+{len(matches)-4})"
            match_text = f'<span title="Matched on hostname/OS/CPE heuristics">{h(match_text)}</span>'
        else:
            match_text = '<span class="muted">None</span>'
        rows += (
            f'<tr><td><input type="checkbox" name="ids" value="{h(c.cve_id)}"></td><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{h(c.cve_id)}" target="_blank">{h(c.cve_id)}</a></td>'
            f'<td>{h((c.description or "")[:140])}</td><td>{h(c.severity or "-")}</td><td>{h(c.cvss_score or "-")}</td>'
            f'<td>{"Yes" if c.kev else "No"}</td><td>{ssvc_views.cell(latest, c.cve_id)}</td><td>{h(c.epss or "-")}</td>'
            f'<td style="font-size:0.85rem;">{h(match_text)}</td><td>{c.created_at}</td>'
            f'<td><a href="/ai/exploitability/{h(c.cve_id)}" style="color:var(--accent);">Assess</a> · <a href="/cves/delete/{h(c.cve_id)}" style="color:#ff7b72;" onclick="return confirm(\'Delete this CVE?\')">Delete</a></td></tr>'
        )
    if not rows:
        rows = "<tr><td colspan='11' class='muted'>No CVEs found</td></tr>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>CVEs · Wardline Aegis VRX</title>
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
            header {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 0.85rem 2rem; display: flex; justify-content: space-between; position: sticky; top: 0; }}
            .brand h1 {{ margin: 0; font-size: 1.25rem; font-weight: 650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color: var(--muted); text-decoration: none; margin-left: 1.75rem; font-size: 0.92rem; }}
            nav a:hover {{ color: var(--text); }}
            .container {{ max-width: 1200px; margin: 0 auto; padding: 2rem 1.5rem 4rem; }}
            h1 {{ margin: 0 0 1.25rem; font-size: 1.4rem; font-weight: 600; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 0.5rem; font-size: 0.9rem; }}
            th, td {{ border: 1px solid var(--border); padding: 0.75rem 0.9rem; text-align: left; }}
            th {{ background: var(--surface); font-weight: 600; color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.03em; }}
            tr:hover td {{ background: rgba(77, 142, 255, 0.04); }}
            .cve-link {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
            .cve-link:hover {{ text-decoration: underline; }}
            .search-box {{ margin: 1.25rem 0; display: flex; gap: 0.6rem; align-items: center; }}
            input[type="text"], input[type="file"] {{
                padding: 0.65rem 0.9rem;
                background: #12161e;
                border: 1px solid var(--border);
                border-radius: 8px;
                color: var(--text);
                font-size: 0.92rem;
            }}
            input:focus {{ outline: none; border-color: var(--accent); }}
            button, .btn {{
                padding: 0.65rem 1.25rem;
                background: var(--accent);
                color: #fff;
                border: none;
                border-radius: 8px;
                font-weight: 600;
                font-size: 0.9rem;
                cursor: pointer;
            }}
            button:hover {{ background: #3a7aed; }}
            form.inline {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin: 1.5rem 0; display: flex; gap: 0.75rem; align-items: center; }}
            .export-links {{ text-align: right; margin: 0.75rem 0; }}
            .export-links a {{ color: var(--accent); margin-left: 1.25rem; text-decoration: none; font-size: 0.9rem; }}
            .export-links a:hover {{ text-decoration: underline; }}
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
            <h1>Tracked CVEs</h1>
            {flash_html(msg, error)}
            <form class="inline" method="post" action="/cves/add">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required style="flex:1; max-width:280px;">
                <button type="submit">Add & Enrich CVE</button>
            </form>
            <div class="search-box">
                <form method="get" action="/cves" style="display:flex; gap:0.6rem; align-items:center;">
                    <input type="text" name="q" value="{h(q)}" placeholder="Search CVE or description..." style="min-width:280px;">
                    <button type="submit">Search</button>
                    {f'<a href="/cves" style="color:var(--muted); margin-left:0.5rem; text-decoration:none;">Clear</a>' if q else ''}
                </form>
            </div>
            <div class="export-links">
                <a href="/export/cves?format=csv">Export CSV</a>
                <a href="/export/cves?format=xlsx">Export XLSX</a>
            </div>
            <form method="post" action="/cves/delete-selected" onsubmit="return confirm('Delete the selected CVEs?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;">
            <table>
                <tr>
                    <th></th><th>CVE</th><th>Description</th><th>Severity</th><th>CVSS</th><th>KEV</th><th>SSVC</th><th>EPSS</th><th>Possible Assets</th><th>Added</th><th>Actions</th>
                </tr>
                {rows}
            </table>
            <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
            </form>
        </div>
    </body>
    </html>
    """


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
