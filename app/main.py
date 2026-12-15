from fastapi import FastAPI, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from sqlalchemy import text
import os
import re

from .database import get_db
from .api.auth import router as auth_router
from .config import get_settings
from .models import CVE

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange",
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

STYLE = """
<style>
    :root {
        --bg: #f8fafc;
        --text: #0f172a;
        --muted: #64748b;
        --header-bg: #0f172a;
        --header-text: #f8fafc;
        --nav-bg: #1e293b;
        --accent: #059669;
        --accent-hover: #047857;
        --card-bg: #ffffff;
        --border: #e2e8f0;
        --link: #0f172a;
        --danger: #dc2626;
        --warning: #d97706;
        --shadow: 0 1px 3px 0 rgb(0 0 0 / 0.1), 0 1px 2px -1px rgb(0 0 0 / 0.1);
        --shadow-md: 0 4px 6px -1px rgb(0 0 0 / 0.1), 0 2px 4px -2px rgb(0 0 0 / 0.1);
    }
    [data-theme="dark"] {
        --bg: #0f172a;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --header-bg: #020617;
        --header-text: #f8fafc;
        --nav-bg: #1e293b;
        --accent: #10b981;
        --accent-hover: #059669;
        --card-bg: #1e293b;
        --border: #334155;
        --link: #93c5fd;
        --danger: #f87171;
        --warning: #fbbf24;
        --shadow: 0 1px 3px 0 rgb(0 0 0 / 0.3);
        --shadow-md: 0 4px 6px -1px rgb(0 0 0 / 0.4);
    }
    * { box-sizing: border-box; }
    body {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        margin: 0;
        background: var(--bg);
        color: var(--text);
        font-size: var(--font-size, 16px);
        line-height: 1.6;
    }
    header {
        background: var(--header-bg);
        color: var(--header-text);
        padding: 1rem 2rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
        box-shadow: var(--shadow-md);
    }
    header h1 { margin: 0; font-size: 1.5rem; font-weight: 700; letter-spacing: -0.025em; }
    nav {
        background: var(--nav-bg);
        padding: 0.75rem 2rem;
        display: flex;
        gap: 0.5rem;
        align-items: center;
        border-bottom: 1px solid var(--border);
    }
    nav a {
        color: #cbd5e1;
        text-decoration: none;
        font-weight: 500;
        padding: 0.5rem 1rem;
        border-radius: 6px;
        transition: all 0.15s ease;
    }
    nav a:hover { background: rgba(255,255,255,0.08); color: white; }
    nav a.active { background: var(--accent); color: white; }
    .user-info { margin-left: auto; color: var(--accent); font-weight: 600; }
    main { padding: 2rem; max-width: 1280px; margin: 0 auto; }
    .card {
        background: var(--card-bg);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.75rem;
        margin-bottom: 1.5rem;
        box-shadow: var(--shadow);
    }
    .metrics {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 1.25rem;
        margin-bottom: 2rem;
    }
    .metric {
        background: var(--card-bg);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        box-shadow: var(--shadow);
        transition: transform 0.15s ease, box-shadow 0.15s ease;
    }
    .metric:hover { transform: translateY(-2px); box-shadow: var(--shadow-md); }
    .metric h3 { margin: 0 0 0.75rem 0; font-size: 0.875rem; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; }
    .metric .value { font-size: 2.25rem; font-weight: 800; color: var(--accent); line-height: 1; }
    .metric.warning .value { color: var(--warning); }
    .metric.danger .value { color: var(--danger); }
    .metric small { display: block; margin-top: 0.5rem; color: var(--muted); font-size: 0.75rem; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border-bottom: 1px solid var(--border); padding: 0.875rem 1rem; text-align: left; }
    th { background: var(--header-bg); color: var(--header-text); font-weight: 600; font-size: 0.875rem; }
    tr:hover td { background: rgba(0,0,0,0.02); }
    [data-theme="dark"] tr:hover td { background: rgba(255,255,255,0.03); }
    a { color: var(--link); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .login-link, .logged-in { color: var(--accent); font-weight: 600; }
    form { margin: 1.25rem 0; }
    label { display: block; margin-bottom: 0.25rem; font-weight: 500; font-size: 0.875rem; }
    input, textarea, button, select {
        padding: 0.625rem 0.75rem;
        border: 1px solid var(--border);
        border-radius: 6px;
        font-size: 1rem;
        background: var(--card-bg);
        color: var(--text);
        width: 100%;
        max-width: 400px;
    }
    button {
        background: var(--accent);
        color: white;
        border: none;
        cursor: pointer;
        font-weight: 600;
        width: auto;
        padding: 0.625rem 1.25rem;
        transition: background 0.15s ease;
    }
    button:hover { background: var(--accent-hover); }
    .error { color: var(--danger); font-weight: 500; margin: 0.5rem 0; }
    .success { color: var(--accent); font-weight: 500; margin: 0.5rem 0; }
    .controls { display: flex; gap: 1rem; align-items: center; }
    .controls label { margin: 0; font-size: 0.875rem; }
    .controls select { width: auto; }
    footer {
        text-align: center;
        padding: 2rem;
        color: var(--muted);
        font-size: 0.875rem;
        border-top: 1px solid var(--border);
        margin-top: 3rem;
    }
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
        user_html = '<a href="/docs" class="login-link">Login</a>'
    return f"""
    <nav>
        <a href="/" class="{'active' if active=='dashboard' else ''}">Dashboard</a>
        <a href="/cves" class="{'active' if active=='cves' else ''}">CVE Research</a>
        <a href="/status" class="{'active' if active=='status' else ''}">System Status</a>
        <a href="/docs">API Docs</a>
        {user_html}
    </nav>
    """

def header_html():
    return """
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
    """

@app.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    cve_count = db.query(CVE).count()
    recent_cves = db.query(CVE).order_by(CVE.created_at.desc()).limit(5).all()
    recent_rows = ""
    for c in recent_cves:
        recent_rows += f"<tr><td><strong>{c.cve_id}</strong></td><td>{c.description or '—'}</td><td>{c.source or '—'}</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Dashboard · Wardline Aegis VRX</title>
        {STYLE}
    </head>
    <body>
        {header_html()}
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
                    <small>Phase 2 Feed</small>
                </div>
                <div class="metric danger">
                    <h3>High EPSS</h3>
                    <div class="value">—</div>
                    <small>Phase 2 Feed</small>
                </div>
                <div class="metric">
                    <h3>Open Assessments</h3>
                    <div class="value">0</div>
                    <small>Decision Journal</small>
                </div>
            </div>
            <div class="card">
                <h2 style="margin-top:0;">Recent Activity</h2>
                <table>
                    <tr><th>CVE ID</th><th>Description</th><th>Source</th></tr>
                    {recent_rows or '<tr><td colspan="3" style="text-align:center; color:var(--muted);">No CVEs yet. Start by adding research items.</td></tr>'}
                </table>
                <p style="margin-top:1.25rem;"><a href="/cves" style="font-weight:600;">Open CVE Research workspace →</a></p>
            </div>
            <div class="card">
                <h2 style="margin-top:0;">Intelligence Pipeline</h2>
                <p style="color:var(--muted); margin-bottom:0;">NVD · CISA KEV · FIRST EPSS · CVE.org · Vendor Advisories<br>Live enrichment and risk scoring activate in Phase 2.</p>
            </div>
        </main>
        <footer>Wardline Aegis VRX · Phase 1 Foundation · Vulnerability Research eXchange</footer>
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
        db_status = f"Error"
        color = "var(--danger)"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>System Status · Wardline Aegis VRX</title>
        {STYLE}
    </head>
    <body>
        {header_html()}
        {nav_html(user, "status")}
        <main>
            <div class="card">
                <h2 style="margin-top:0;">System Status</h2>
                <p>Application: <strong style="color:var(--accent);">Online</strong></p>
                <p>Database: <strong style="color:{color};">{db_status}</strong></p>
                <p>Phase: 1 Foundation</p>
            </div>
        </main>
        <footer>Wardline Aegis VRX · Phase 1 Foundation</footer>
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
    cves = query.order_by(CVE.created_at.desc()).all()
    rows = ""
    for c in cves:
        delete_cell = f'<td><a href="/cves/delete/{c.id}" style="color:var(--danger); font-weight:500;" onclick="return confirm(\'Delete {c.cve_id}?\')">Delete</a></td>' if user else "<td>—</td>"
        rows += f"<tr><td><strong>{c.cve_id}</strong></td><td>{c.description or '—'}</td><td>{c.source or '—'}</td>{delete_cell}</tr>"
    error_html = f'<p class="error">{error}</p>' if error else ""
    success_html = f'<p class="success">{success}</p>' if success else ""
    form_html = ""
    if user:
        form_html = f"""
            <div class="card">
                <h3 style="margin-top:0;">Add New CVE</h3>
                {error_html}
                {success_html}
                <form method="post" action="/cves">
                    <div><label>CVE ID</label><input name="cve_id" required placeholder="CVE-YYYY-NNNN"></div>
                    <div><label>Description</label><textarea name="description" rows="3" placeholder="Brief description or notes"></textarea></div>
                    <div><label>Source</label><input name="source" value="manual"></div>
                    <button type="submit">Add CVE</button>
                </form>
            </div>
        """
    else:
        form_html = '<div class="card"><p style="color:var(--muted);">Log in to add or manage CVEs.</p></div>'
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>CVE Research · Wardline Aegis VRX</title>
        {STYLE}
    </head>
    <body>
        {header_html()}
        {nav_html(user, "cves")}
        <main>
            <h2 style="margin-top:0;">CVE Research</h2>
            {form_html}
            <div class="card">
                <form method="get" action="/cves" style="display:flex; gap:0.75rem; align-items:end; flex-wrap:wrap;">
                    <div style="flex:1; min-width:250px;">
                        <label>Search</label>
                        <input name="search" placeholder="CVE ID or description" value="{search}">
                    </div>
                    <button type="submit">Search</button>
                    <a href="/cves" style="padding:0.625rem 0;">Clear</a>
                </form>
                <table>
                    <tr><th>CVE ID</th><th>Description</th><th>Source</th><th>Actions</th></tr>
                    {rows or '<tr><td colspan="4" style="text-align:center; color:var(--muted); padding:2rem;">No CVEs match your search.</td></tr>'}
                </table>
            </div>
        </main>
        <footer>Wardline Aegis VRX · Phase 1 Foundation</footer>
    </body>
    </html>
    """

@app.post("/cves")
def create_cve(request: Request, cve_id: str = Form(...), description: str = Form(""), source: str = Form("manual"), db: Session = Depends(get_db)):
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
