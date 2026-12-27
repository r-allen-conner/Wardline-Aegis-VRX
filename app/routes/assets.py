"""Pages and actions: assets."""
from app.security import h
from fastapi import APIRouter
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from fastapi import File
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from fastapi import UploadFile
import csv
from app.shared import find_matching_cves
from app.shared import flash_html
from app.database import get_db
from app.import_templates import get_mapping
from app.import_templates import get_template_choices
import io
from openpyxl import load_workbook
from app.shared import nav_active
from app.shared import require_auth

router = APIRouter()


@router.get("/assets", response_class=HTMLResponse)
def assets_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    assets = db.query(Asset).order_by(Asset.created_at.desc()).limit(200).all()
    cves = db.query(CVE).all()

    rows = ""
    for a in assets:
        matches = find_matching_cves(a, cves)
        match_text = ", ".join([m.cve_id for m in matches[:4]]) or "-"
        if len(matches) > 4:
            match_text += f" (+{len(matches)-4})"
        rows += (
            f"<tr><td><input type='checkbox' name='ids' value='{a.id}'></td><td>{h(a.hostname or '-')}</td><td>{h(a.ip or '-')}</td><td>{h(a.os or '-')}</td>"
            f"<td>{h(a.owner or '-')}</td><td>{h(a.criticality or '-')}</td><td>{h(a.source or '-')}</td>"
            f"<td style='font-size:0.85rem;'>{h(match_text)}</td><td><a href='/assets/delete/{a.id}' style='color:#ff7b72;' onclick=\"return confirm('Delete this asset?')\">Delete</a></td></tr>"
        )
    if not rows:
        rows = "<tr><td colspan='7' class='muted'>No assets yet</td></tr>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Assets · Wardline Aegis VRX</title>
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
            form {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin: 1.5rem 0; }}
            input[type="file"] {{ padding: 0.5rem; }}
            button {{ padding: 0.65rem 1.25rem; background: var(--accent); color: #fff; border: none; border-radius: 8px; font-weight: 600; cursor: pointer; }}
            button:hover {{ background: #3a7aed; }}
            .export-links {{ text-align: right; margin: 0.75rem 0; }}
            .export-links a {{ color: var(--accent); margin-left: 1.25rem; text-decoration: none; font-size: 0.9rem; }}
            .alert {{ padding: 0.85rem 1.1rem; border-radius: 8px; margin: 1rem 0 1.5rem; font-size: 0.92rem; }}
            .alert-success {{ background: rgba(46, 160, 67, 0.12); border: 1px solid rgba(46, 160, 67, 0.4); color: #7ee787; }}
            .alert-error {{ background: rgba(215, 58, 73, 0.12); border: 1px solid rgba(215, 58, 73, 0.4); color: #ff7b72; }}
            .muted {{ color: var(--muted); }}
            label {{ display: block; margin-bottom: 0.4rem; color: var(--muted); font-size: 0.9rem; }}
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
            <h1>Assets (CMDB / Inventory)</h1>
            <div class="card" style="margin-bottom:1.5rem; background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.25rem;">
                <h3 style="margin-top:0;">Import from CMDB or ServiceNow</h3>
                <p style="color:#9aa3b5; margin:0.5rem 0;">
                    Export assets from ServiceNow, your CMDB, or a vulnerability scanner as CSV or XLSX.
                    Use the vendor template dropdown below to map columns automatically.
                    Once assets are imported, the Possible Assets column on the CVEs page will begin showing matches.
                </p>
            </div>
            {flash_html(msg, error)}
            <form method="post" action="/assets/import" enctype="multipart/form-data">
                <label>Vendor template</label>
                <select name="template" required>
                    {''.join([f'<option value="{k}">{n}</option>' for k, n in get_template_choices()])}
                </select>
                <label style="margin-top:0.75rem;">Import CSV or XLSX</label>
                <input type="file" name="file" accept=".csv,.xlsx" required>
                <button type="submit" style="margin-top:0.75rem;">Import</button>
            </form>
            <div class="export-links">
                <a href="/export/assets?format=csv">Export CSV</a>
                <a href="/export/assets?format=xlsx">Export XLSX</a>
            </div>
            <form method="post" action="/assets/delete-selected" onsubmit="return confirm('Delete the selected assets?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;">
            <table>
                <tr><th></th><th>Hostname</th><th>IP</th><th>OS</th><th>Owner</th><th>Criticality</th><th>Source</th><th>Possible CVEs</th></tr>
                {rows}
            </table>
            <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
            </form>
        </div>
    </body>
    </html>
    """


@router.post("/assets/import")
async def assets_import(request: Request, file: UploadFile = File(...), template: str = Form("generic"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    content = await file.read()
    filename = file.filename.lower()
    rows = []
    try:
        if filename.endswith(".csv"):
            text = content.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text))
            rows = list(reader)
        elif filename.endswith(".xlsx"):
            wb = load_workbook(io.BytesIO(content), read_only=True)
            ws = wb.active
            headers = [cell.value for cell in next(ws.iter_rows(min_row=1, max_row=1))]
            for row in ws.iter_rows(min_row=2, values_only=True):
                rows.append(dict(zip(headers, row)))
        else:
            return RedirectResponse("/assets?error=Only+CSV+or+XLSX+files+are+supported", status_code=303)
    except Exception:
        return RedirectResponse("/assets?error=Could+not+parse+the+file", status_code=303)

    count = 0
    mapping = get_mapping(template)
    def pick(row, field):
        wanted = {c.strip().lower() for c in mapping.get(field, [])}
        for k, v in row.items():
            if k is not None and k.strip().lower() in wanted and v not in (None, ""):
                return str(v).strip()
        return ""
    for r in rows:
        db.add(Asset(
            hostname=pick(r, "hostname"),
            ip=pick(r, "ip"),
            os=pick(r, "os"),
            owner=pick(r, "owner"),
            criticality=pick(r, "criticality"),
            source=pick(r, "source") or "Import",
            notes=pick(r, "notes"),
        ))
        count += 1
    db.commit()
    return RedirectResponse(f"/assets?msg=Imported+{count}+assets", status_code=303)


@router.get("/assets/delete/{asset_id}")
def delete_asset(request: Request, asset_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if a:
        db.delete(a)
        db.commit()
    return RedirectResponse("/assets?msg=Asset+deleted", status_code=303)


@router.post("/assets/delete-selected")
def delete_selected_assets(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Asset).filter(Asset.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assets?msg=Selected+assets+deleted", status_code=303)
