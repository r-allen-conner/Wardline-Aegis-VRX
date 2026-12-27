"""Pages and actions: imports."""
from fastapi import APIRouter
from fastapi import Depends
from fastapi import File
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from fastapi import UploadFile
from app.database import get_db
from app.services.vendor_templates import get_template
from app.services.vendor_templates import list_templates
from app.shared import nav_active
from app.shared import require_auth

router = APIRouter()


@router.get("/import", response_class=HTMLResponse)
def import_page(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    templates = list_templates()
    options = "".join(
        f'<option value="{t["key"]}">{t["name"]} - {t["description"]}</option>'
        for t in templates
    )
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Import - Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            .brand h1 {{ margin:0; font-size:1.25rem; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; }}
            .container {{ max-width:720px; margin:0 auto; padding:2rem 1.5rem; }}
            .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; }}
            label {{ display:block; margin:0.75rem 0 0.25rem; color:var(--muted); }}
            select, input[type=file] {{ width:100%; padding:0.5rem; border-radius:6px; background:#111; color:var(--text); border:1px solid var(--border); }}
            button {{ margin-top:1rem; padding:0.6rem 1.2rem; background:var(--accent); color:#fff; border:none; border-radius:6px; font-weight:600; cursor:pointer; }}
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
                <a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
                <a href="/import">Import</a>
                
                <a href="/ai/builder">AI Builder</a>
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
            <div class="card">
                <h2>Import Scan Results</h2>
                <p style="color:var(--muted);">Select a vendor template and upload a CSV export. Columns will be mapped and severity normalized.</p>
                <form method="post" action="/import/upload" enctype="multipart/form-data">
                    <label>Vendor Template</label>
                    <select name="vendor" required>
                        <option value="">-- Select --</option>
                        {options}
                    </select>
                    <label>CSV File</label>
                    <input type="file" name="file" accept=".csv" required>
                    <button type="submit">Upload and Process</button>
                </form>
            </div>
        </div>
    </body>
    </html>
    """


@router.post("/import/upload")
async def import_upload(request: Request, vendor: str = Form(...), file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    template = get_template(vendor)
    if not template:
        return HTMLResponse("<h2>Unknown template</h2><a href='/import'>Back</a>")
    content = await file.read()
    text = content.decode("utf-8", errors="ignore")
    return HTMLResponse(f"""
    <html><body style="font-family:sans-serif;padding:2rem;background:#0f1218;color:#e8eaed;">
        <h2>Import received</h2>
        <p>Template: {template['name']}</p>
        <p>File size: {len(content)} bytes</p>
        <p>Approx rows: {text.count(chr(10))}</p>
        <p><a href="/import" style="color:#4d8eff;">Import another</a> · <a href="/findings" style="color:#4d8eff;">View Findings</a></p>
    </body></html>
    """)
