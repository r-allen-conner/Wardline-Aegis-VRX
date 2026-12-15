from fastapi import FastAPI, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from sqlalchemy import text, func
import os
import re

from .database import get_db
from .api.auth import router as auth_router
from .config import get_settings
from .models import CVE

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)

os.makedirs("data", exist_ok=True)
settings = get_settings()

app.include_router(auth_router, prefix="/api/v1")

def get_current_user(request: Request):
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        username: str = payload.get("sub")
        if username is None:
            return None
        return {"username": username}
    except JWTError:
        return None

def is_valid_cve_id(cve_id: str) -> bool:
    return bool(re.match(r"^CVE-\d{4}-\d{4,}$", cve_id.strip().upper()))

NAV_STYLE = """
<style>
    :root {
        --bg: #f5f7fa;
        --text: #1a1a1a;
        --header-bg: #0f172a;
        --header-text: #ffffff;
        --nav-bg: #1e293b;
        --accent: #10b981;
        --card-bg: #ffffff;
        --border: #e2e8f0;
        --link: #0f172a;
        --danger: #ef4444;
        --warning: #f59e0b;
    }
    [data-theme="dark"] {
        --bg: #0f172a;
        --text: #e2e8f0;
        --header-bg: #020617;
        --header-text: #f8fafc;
        --nav-bg: #1e293b;
        --accent: #34d399;
        --card-bg: #1e293b;
        --border: #334155;
        --link: #93c5fd;
        --danger: #f87171;
        --warning: #fbbf24;
    }
    * { box-sizing: border-box; }
    body {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        margin: 0;
        background: var(--bg);
        color: var(--text);
        font-size: var(--font-size, 16px);
        line-height: 1.6;
    }
    header {
        background: var(--header-bg);
        color: var(--header-text);
        padding: 0.75rem 2rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    header h1 { margin: 0; font-size: 1.4rem; font-weight: 600; }
    nav {
        background: var(--nav-bg);
        padding: 0.5rem 2rem;
        display: flex;
        gap: 1.5rem;
        align-items: center;
    }
    nav a {
        color: #e2e8f0;
        text-decoration: none;
        font-weight: 500;
        padding: 0.4rem 0.8rem;
        border-radius: 4px;
    }
    nav a:hover { background: rgba(255,255,255,0.1); }
    nav a.active { background: var(--accent); color: white; }
    .user-info { margin-left: auto; color: var(--accent); font-weight: 600; }
    main { padding: 2rem; max-width: 1200px; margin: 0 auto; }
    .card {
        background: var(--card-bg);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 1.5rem;
        margin-bottom: 1.5rem;
        box-shadow: 0 1px 3px rgba(0,0,0,0.05);
    }
    .metrics {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 1rem;
        margin-bottom: 1.5rem;
    }
    .metric {
        background: var(--card-bg);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 1.25rem;
        text-align: center;
    }
    .metric h3 { margin: 0 0 0.5rem 0; font-size: 0.9rem; color: #64748b; }
    .metric .value { font-size: 2rem; font-weight: 700; color: var(--accent); }
    .metric.warning .value { color: var(--warning); }
    .metric.danger .value { color: var(--danger); }
    table { width: 100%; border-collapse: collapse; }
    th, td { border: 1px solid var(--border); padding: 0.75rem; text-align: left; }
    th { background: var(--header-bg); color: var(--header-text); }
    a { color: var(--link); }
    .login-link, .logged-in { color: var(--accent); font-weight: 600; }
    form { margin: 1rem 0; }
    input, textarea, button, select {
        padding: 0.5rem;
        border: 1px solid var(--border);
        border-radius: 4px;
        font-size: 1rem;
        background: var(--card-bg);
        color: var(--text);
    }
    button { background: var(--accent); color: white; border: none; cursor: pointer; font-weight: 500; }
    button:hover { opacity: 0.9; }
    .error { color: var(--danger); font-weight: 500; }
    .success { color: var(--accent); font-weight: 500; }
    .controls { display: flex; gap: 1rem; align-items: center; }
</style>
<script>
function setTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('theme', theme);
}
function setFontSize(size) {
    document.documentElement.style.setProperty('--font-size', size + 'px');
    localStorage.setItem('fontSize', size);
}
window.addEventListener('DOMContentLoaded', () => {
    const savedTheme = localStorage.getItem('theme') || 'light';
    const savedSize = localStorage.getItem('fontSize') || '16';
    setTheme(savedTheme);
    setFontSize(savedSize);
    const themeSelect = document.getElementById('theme-select');
    const fontSelect = document.getElementById('font-select');
    if (themeSelect) themeSelect.value = savedTheme;
    if (fontSelect) fontSelect.value = savedSize;
});
</script>
"""

def nav_html(user, active=""):
    user_html = ""
    if user:
        user_html = f'<span class="user-info">Logged in as {user["username"]} · <a href="#" onclick="event.preventDefault(); fetch(\'/api/v1/auth/logout\', {{method: \'POST\'}}).then(() => location.href=\'/\');" style="color:#f87171;">Logout</a></span>'
    else:
        user_html = '<a href="/docs" class="login-link">Login via API Docs</a>'
    return f"""
    <nav>
        <a href="/" class="{'active' if active=='dashboard' else ''}">Dashboard</a>
        <a href="/cves" class="{'active' if active=='cves' else ''}">CVE Research</a>
        <a href="/status" class="{'active' if active=='status' else ''}">System Status</a>
        <a href="/docs">API Docs</a>
        {user_html}
    </nav>
    """

@app.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    cve_count = db.query(CVE).count()
    recent_cves = db.query(CVE).order_by(CVE.created_at.desc()).limit(5).all()
    recent_rows = ""
    for c in recent_cves:
        recent_rows += f"<tr><td>{c.cve_id}</td><td>{c.description or ''}</td><td>{c.source or ''}</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        {NAV_STYLE}
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
            <div class="controls">
                <label>Theme 
                    <select id="theme-select" onchange="setTheme(this.value)">
                        <option value="light">Light</option>
                        <option value="dark">Dark</option>
                    </select>
                </label>
                <label>Font 
                    <select id="font-select" onchange="setFontSize(this.value)">
                        <option value="14">Small</option>
                        <option value="16">Normal</option>
                        <option value="18">Large</option>
                        <option value="20">Extra Large</option>
                    </select>
                </label>
            </div>
        </header>
        {nav_html(user, "dashboard")}
        <main>
            <div class="metrics">
                <div class="metric">
                    <h3>CVEs Tracked</h3>
                    <div class="value">{cve_count}</div>
                </div>
                <div class="metric warning">
                    <h3>KEV Listed</h3>
                    <div class="value">—</div>
                    <small>Phase 2</small>
                </div>
                <div class="metric danger">
                    <h3>High EPSS</h3>
                    <div class="value">—</div>
                    <small>Phase 2</small>
                </div>
                <div class="metric">
                    <h3>Open Assessments</h3>
                    <div class="value">0</div>
                </div>
            </div>
            <div class="card">
                <h2>Recent CVEs</h2>
                <table>
                    <tr><th>CVE ID</th><th>Description</th><th>Source</th></tr>
                    {recent_rows or '<tr><td colspan="3">No CVEs yet. Add some in CVE Research.</td></tr>'}
                </table>
                <p style="margin-top:1rem;"><a href="/cves">View full CVE Research workspace →</a></p>
            </div>
            <div class="card">
                <h2>Intelligence Feeds (Phase 2)</h2>
                <p>NVD · CISA KEV · EPSS · CVE.org · Vendor Advisories</p>
                <p>These live feeds will populate the metrics above and power exploitability analysis.</p>
            </div>
        </main>
    </body>
    </html>
    """

@app.get("/status", response_class=HTMLResponse)
def status_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    try:
        db.execute(text("SELECT 1"))
        db_status = "Connected"
        color = "var(--accent)"
    except Exception as e:
        db_status = f"Error: {str(e)}"
        color = "var(--danger)"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>System Status - Wardline Aegis VRX</title>
        {NAV_STYLE}
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
            <div class="controls">
                <label>Theme 
                    <select id="theme-select" onchange="setTheme(this.value)">
                        <option value="light">Light</option>
                        <option value="dark">Dark</option>
                    </select>
                </label>
                <label>Font 
                    <select id="font-select" onchange="setFontSize(this.value)">
                        <option value="14">Small</option>
                        <option value="16">Normal</option>
                        <option value="18">Large</option>
                        <option value="20">Extra Large</option>
                    </select>
                </label>
            </div>
        </header>
        {nav_html(user, "status")}
        <main>
            <div class="card">
                <h2>System Status</h2>
                <p>Application: <strong style="color:var(--accent);">Online</strong></p>
                <p>Database: <strong style="color:{color};">{db_status}</strong></p>
                <p>Phase: 1 Foundation</p>
            </div>
        </main>
    </body>
    </html>
    """

@app.get("/cves", response_class=HTMLResponse)
def list_cves(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    error = request.query_params.get("error", "")
    success = request.query_params.get("success", "")
    search = request.query_params.get("search", "").strip()
    query = db.query(CVE)
    if search:
        query = query.filter(
            (CVE.cve_id.ilike(f"%{search}%")) | (CVE.description.ilike(f"%{search}%"))
        )
    cves = query.all()
    rows = ""
    for c in cves:
        delete_cell = ""
        if user:
            delete_cell = f'<td><a href="/cves/delete/{c.id}" style="color:var(--danger);" onclick="return confirm(\'Delete {c.cve_id}?\')">Delete</a></td>'
        else:
            delete_cell = "<td>—</td>"
        rows += f"<tr><td>{c.cve_id}</td><td>{c.description or ''}</td><td>{c.source or ''}</td>{delete_cell}</tr>"
    error_html = f'<p class="error">{error}</p>' if error else ""
    success_html = f'<p class="success">{success}</p>' if success else ""
    form_html = ""
    if user:
        form_html = f"""
            <div class="card">
                <h3>Add New CVE</h3>
                {error_html}
                {success_html}
                <form method="post" action="/cves">
                    <div><label>CVE ID<br><input name="cve_id" required placeholder="CVE-YYYY-NNNN"></label></div>
                    <div><label>Description<br><textarea name="description" rows="3"></textarea></label></div>
                    <div><label>Source<br><input name="source" value="manual"></label></div>
                    <button type="submit">Add CVE</button>
                </form>
            </div>
        """
    else:
        form_html = '<div class="card"><p>Log in to add or delete CVEs.</p></div>'
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>CVE Research - Wardline Aegis VRX</title>
        {NAV_STYLE}
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
            <div class="controls">
                <label>Theme 
                    <select id="theme-select" onchange="setTheme(this.value)">
                        <option value="light">Light</option>
                        <option value="dark">Dark</option>
                    </select>
                </label>
                <label>Font 
                    <select id="font-select" onchange="setFontSize(this.value)">
                        <option value="14">Small</option>
                        <option value="16">Normal</option>
                        <option value="18">Large</option>
                        <option value="20">Extra Large</option>
                    </select>
                </label>
            </div>
        </header>
        {nav_html(user, "cves")}
        <main>
            <h2>CVE Research</h2>
            {form_html}
            <div class="card">
                <form method="get" action="/cves">
                    <input name="search" placeholder="Search CVE ID or description" value="{search}" style="width:300px;">
                    <button type="submit">Search</button>
                    <a href="/cves" style="margin-left:1rem;">Clear</a>
                </form>
                <table>
                    <tr><th>CVE ID</th><th>Description</th><th>Source</th><th>Actions</th></tr>
                    {rows or '<tr><td colspan="4">No CVEs found.</td></tr>'}
                </table>
            </div>
        </main>
    </body>
    </html>
    """

@app.post("/cves")
def create_cve(
    request: Request,
    cve_id: str = Form(...),
    description: str = Form(""),
    source: str = Form("manual"),
    db: Session = Depends(get_db)
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/cves?error=You+must+be+logged+in+to+add+a+CVE", status_code=303)
    cve_id = cve_id.strip().upper()
    if not is_valid_cve_id(cve_id):
        return RedirectResponse(url="/cves?error=Invalid+CVE+ID+format.+Use+CVE-YYYY-NNNN", status_code=303)
    existing = db.query(CVE).filter(CVE.cve_id == cve_id).first()
    if existing:
        return RedirectResponse(url="/cves?error=CVE+already+exists", status_code=303)
    new_cve = CVE(cve_id=cve_id, description=description, source=source)
    db.add(new_cve)
    db.commit()
    return RedirectResponse(url=f"/cves?success=CVE+{cve_id}+added+successfully", status_code=303)

@app.get("/cves/delete/{cve_db_id}")
def delete_cve(cve_db_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/cves?error=You+must+be+logged+in+to+delete+a+CVE", status_code=303)
    cve = db.query(CVE).filter(CVE.id == cve_db_id).first()
    if cve:
        db.delete(cve)
        db.commit()
        return RedirectResponse(url=f"/cves?success=CVE+{cve.cve_id}+deleted", status_code=303)
    return RedirectResponse(url="/cves?error=CVE+not+found", status_code=303)

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
