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

@app.get("/", response_class=HTMLResponse)
def root():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            body { font-family: system-ui, sans-serif; margin: 2rem; }
            header { background: #1a1a2e; color: white; padding: 1rem; }
            a { color: #1a1a2e; }
            a.login-link { color: green; font-weight: bold; }
        </style>
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
        </header>
        <main>
            <h2>Dashboard</h2>
            <p>Phase 1 Foundation is running.</p>
            <p>Status: Online</p>
            <p><a href="/status">Database Status</a></p>
            <p><a href="/cves">CVE List</a></p>
            <p><a href="/docs" class="login-link">API Docs (login here)</a></p>
        </main>
    </body>
    </html>
    """

@app.get("/status")
def status(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        db_status = f"error: {str(e)}"
    return {"app": "ok", "database": db_status, "phase": "1"}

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
        delete_link = ""
        if user:
            delete_link = f'<td><a href="/cves/delete/{c.id}" style="color:red;" onclick="return confirm(\'Delete {c.cve_id}?\')">Delete</a></td>'
        else:
            delete_link = "<td></td>"
        rows += f"<tr><td>{c.cve_id}</td><td>{c.description or ''}</td><td>{c.source or ''}</td>{delete_link}</tr>"
    error_html = f'<p style="color:red;">{error}</p>' if error else ""
    success_html = f'<p style="color:green;">{success}</p>' if success else ""
    form_html = ""
    if user:
        form_html = f"""
            <h3>Add New CVE (<span style="color:green;">logged in as {user['username']}</span>)</h3>
            <p><a href="/api/v1/auth/logout" onclick="event.preventDefault(); fetch('/api/v1/auth/logout', {{method: 'POST'}}).then(() => location.reload());">Logout</a></p>
            {error_html}
            {success_html}
            <form method="post" action="/cves">
                <div><label>CVE ID: <input name="cve_id" required placeholder="CVE-YYYY-NNNN"></label></div>
                <div><label>Description: <textarea name="description"></textarea></label></div>
                <div><label>Source: <input name="source" value="manual"></label></div>
                <button type="submit">Add CVE</button>
            </form>
        """
    else:
        form_html = '<p style="color:#666;">Log in via the API docs to add new CVEs.</p>'
    html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>CVE List - Wardline Aegis VRX</title>
        <style>
            body {{ font-family: system-ui, sans-serif; margin: 2rem; }}
            header {{ background: #1a1a2e; color: white; padding: 1rem; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background: #f2f2f2; }}
            a {{ color: #1a1a2e; }}
            form {{ margin: 1rem 0; }}
            input, textarea {{ margin: 0.3rem 0; padding: 0.4rem; width: 300px; }}
        </style>
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
        </header>
        <main>
            <h2>CVE List</h2>
            <p><a href="/">Back to Dashboard</a></p>
            {form_html}
            <form method="get" action="/cves">
                <input name="search" placeholder="Search CVE ID or description" value="{search}">
                <button type="submit">Search</button>
                <a href="/cves">Clear</a>
            </form>
            <table>
                <tr><th>CVE ID</th><th>Description</th><th>Source</th><th>Actions</th></tr>
                {rows}
            </table>
        </main>
    </body>
    </html>
    """
    return html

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
