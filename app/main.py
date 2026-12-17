from io import StringIO
from fastapi import FastAPI, File, UploadFile, Form, Request, Depends, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from sqlalchemy import text, Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from passlib.context import CryptContext
from datetime import datetime, timedelta
import os
import re
import httpx
import csv
import pandas as pd
import io

from .database import get_db, Base, engine
from .api.auth import router as auth_router
from .config import get_settings
from .models import CVE, User, Evidence, Assessment


Base.metadata.create_all(bind=engine)

app = FastAPI(title="Wardline Aegis VRX", version="0.1.0")
os.makedirs("data", exist_ok=True)
os.makedirs("app/static", exist_ok=True)
settings = get_settings()
app.include_router(auth_router, prefix="/api/v1")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
PAGE_SIZE = 20

def get_kev_data():
    try:
        with httpx.Client(timeout=15.0) as client:
            r = client.get(KEV_URL)
            r.raise_for_status()
            data = r.json()
            vulns = data.get("vulnerabilities", [])
            kev_set = {item["cveID"] for item in vulns}
            newest = sorted(vulns, key=lambda x: x.get("dateAdded", ""), reverse=True)[:5]
            return kev_set, newest
    except Exception:
        return set(), []

def get_epss(cve_id: str) -> str:
    try:
        with httpx.Client(timeout=10.0) as client:
            r = client.get(EPSS_URL, params={"cve": cve_id})
            r.raise_for_status()
            data = r.json()
            if data.get("data"):
                score = float(data["data"][0].get("epss", 0))
                return f"{score:.4f}"
    except Exception:
        pass
    return "—"

def get_current_user(request: Request):
    token = request.cookies.get("access_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        username = payload.get("sub")
        return {"username": username} if username else None
    except JWTError:
        return None

def is_valid_cve_id(cve_id: str) -> bool:
    return bool(re.match(r"^CVE-\d{4}-\d{4,}$", cve_id.strip().upper()))

def paginate(query, page: int):
    total = query.count()
    items = query.offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE).all()
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    return items, total, pages

def pagination_html(page: int, pages: int, base_url: str, search: str = ""):
    if pages <= 1:
        return ""
    q = f"&search={search}" if search else ""
    links = []
    if page > 1:
        links.append(f'<a href="{base_url}?page={page-1}{q}">← Previous</a>')
    links.append(f'<span>Page {page} of {pages}</span>')
    if page < pages:
        links.append(f'<a href="{base_url}?page={page+1}{q}">Next →</a>')
    return f'<div style="margin-top:1rem;display:flex;gap:1rem;align-items:center;">{" ".join(links)}</div>'

STYLE = """
<style>
    :root { --bg:#f8fafc; --text:#0f172a; --muted:#64748b; --header-bg:#0f172a; --header-text:#f8fafc; --nav-bg:#1e293b; --accent:#059669; --accent-hover:#047857; --card-bg:#ffffff; --border:#e2e8f0; --link:#0f172a; --danger:#dc2626; --warning:#d97706; --shadow:0 1px 3px rgba(0,0,0,.1); --shadow-md:0 4px 6px rgba(0,0,0,.1); }
    [data-theme="dark"] { --bg:#0f172a; --text:#f1f5f9; --muted:#94a3b8; --header-bg:#020617; --nav-bg:#1e293b; --accent:#10b981; --accent-hover:#059669; --card-bg:#1e293b; --border:#334155; --link:#93c5fd; --danger:#f87171; --warning:#fbbf24; }
    *{box-sizing:border-box;} body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:var(--bg);color:var(--text);font-size:var(--font-size,16px);line-height:1.6;}
    header{background:var(--header-bg);color:var(--header-text);padding:0.75rem 2rem;display:flex;justify-content:space-between;align-items:center;box-shadow:var(--shadow-md);}
    .logo-container{display:flex;align-items:center;gap:0.75rem;}
    .logo-container img{height:42px;width:auto;}
    header h1{margin:0;font-size:1.35rem;font-weight:700;letter-spacing:-.025em;}
    nav{background:var(--nav-bg);padding:.75rem 2rem;display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;}
    nav a{color:#cbd5e1;text-decoration:none;font-weight:500;padding:.5rem 1rem;border-radius:6px;transition:all .15s;}
    nav a:hover{background:rgba(255,255,255,.08);color:#fff;} nav a.active{background:var(--accent);color:#fff;}
    .user-info{margin-left:auto;color:var(--accent);font-weight:600;}
    main{padding:2rem;max-width:1280px;margin:0 auto;}
    .card{background:var(--card-bg);border:1px solid var(--border);border-radius:12px;padding:1.75rem;margin-bottom:1.5rem;box-shadow:var(--shadow);}
    .metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1.25rem;margin-bottom:2rem;}
    .metric{background:var(--card-bg);border:1px solid var(--border);border-radius:12px;padding:1.5rem;text-align:center;box-shadow:var(--shadow);transition:transform .15s;}
    .metric:hover{transform:translateY(-2px);} .metric h3{margin:0 0 .75rem;font-size:.875rem;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.05em;}
    .metric .value{font-size:2.25rem;font-weight:800;color:var(--accent);} .metric.warning .value{color:var(--warning);} .metric.danger .value{color:var(--danger);}
    .metric small{display:block;margin-top:.5rem;color:var(--muted);font-size:.75rem;}
    table{width:100%;border-collapse:collapse;} th,td{border-bottom:1px solid var(--border);padding:.875rem 1rem;text-align:left;}
    th{background:var(--header-bg);color:var(--header-text);font-weight:600;font-size:.875rem;}
    a{color:var(--link);text-decoration:none;} a:hover{text-decoration:underline;}
    .login-link,.logged-in{color:var(--accent);font-weight:600;}
    input,textarea,button,select{padding:.625rem .75rem;border:1px solid var(--border);border-radius:6px;font-size:1rem;background:var(--card-bg);color:var(--text);width:100%;max-width:400px;}
    button{background:var(--accent);color:#fff;border:none;cursor:pointer;font-weight:600;width:auto;padding:.625rem 1.25rem;}
    button:hover{background:var(--accent-hover);} .error{color:var(--danger);font-weight:500;} .success{color:var(--accent);font-weight:500;}
    .controls{display:flex;gap:1rem;align-items:center;} .controls select{width:auto;}
    footer{text-align:center;padding:2rem;color:var(--muted);font-size:.875rem;border-top:1px solid var(--border);margin-top:3rem;}
    .login-box{max-width:420px;margin:3rem auto;}
    .note,.assessment{background:var(--bg);border-left:3px solid var(--accent);padding:0.75rem 1rem;margin:0.5rem 0;border-radius:4px;}
    .assessment.high{border-left-color:var(--danger);} .assessment.medium{border-left-color:var(--warning);}
    .kev{color:var(--danger);font-weight:700;}
    .epss-high{color:var(--danger);font-weight:600;}
    .action-link{font-size:0.875rem;margin-left:0.75rem;}
    .delete-link{color:var(--danger);}
    .edit-link{color:var(--accent);}
    .export-link{margin-left:1rem;font-size:0.875rem;}
</style>
<script>
function setTheme(t){document.documentElement.setAttribute('data-theme',t);localStorage.setItem('theme',t);}
function setFontSize(s){document.documentElement.style.setProperty('--font-size',s+'px');localStorage.setItem('fontSize',s);}
window.addEventListener('DOMContentLoaded',()=>{const t=localStorage.getItem('theme')||'light';const s=localStorage.getItem('fontSize')||'16';setTheme(t);setFontSize(s);const ts=document.getElementById('theme-select');const fs=document.getElementById('font-select');if(ts)ts.value=t;if(fs)fs.value=s;});
</script>
"""

def nav_html(user, active=""):
    if user:
        user_html = f'<span class="user-info">Logged in as {user["username"]} · <a href="#" onclick="event.preventDefault();fetch(\'/api/v1/auth/logout\',{{method:\'POST\'}}).then(()=>location.href=\'/\');" style="color:#f87171;">Logout</a></span>'
    else:
        user_html = '<a href="/login" class="login-link">Login</a>'
    return f'''<nav>
        <a href="/" class="{"active" if active=="dashboard" else ""}">Dashboard</a>
        <a href="/cves" class="{"active" if active=="cves" else ""}">CVE Research</a>
        <a href="/evidence" class="{"active" if active=="evidence" else ""}">Evidence</a>
        <a href="/assessments" class="{"active" if active=="assessments" else ""}">Assessments</a>
        <a href="/status" class="{"active" if active=="status" else ""}">Status</a>
        <a href="/docs">API Docs</a>
        {user_html}
    </nav>'''

def header_html():
    return '''<header>
        <div class="logo-container">
            <img src="/static/WARDLINE_SECURITY_LLC_LOGOs/logo-header.jpg" alt="Wardline Security">
            <h1>AEGIS VRX</h1>
        </div>
        <div class="controls">
            <label>Theme <select id="theme-select" onchange="setTheme(this.value)"><option value="light">Light</option><option value="dark">Dark</option></select></label>
            <label>Font <select id="font-select" onchange="setFontSize(this.value)"><option value="14">Small</option><option value="16">Normal</option><option value="18">Large</option><option value="20">XL</option></select></label>
        </div>
    </header>'''

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    error = request.query_params.get("error", "")
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Login · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(None)}<main>
    <div class="card login-box">
        <h2 style="margin-top:0">Login</h2>
        {'<p class="error">'+error+'</p>' if error else ''}
        <form method="post" action="/login">
            <div><label>Username</label><input name="username" required autofocus></div>
            <div><label>Password</label><input name="password" type="password" required></div>
            <button type="submit">Login</button>
        </form>
        <p style="color:var(--muted);font-size:0.875rem;margin-top:1rem;">Default: admin / changeme</p>
    </div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.post("/login")
def login_submit(username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user or not pwd_context.verify(password, user.hashed_password):
        return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)
    expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    token = jwt.encode({"sub": user.username, "exp": expire}, settings.secret_key, algorithm=settings.algorithm)
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(key="access_token", value=token, httponly=True, max_age=settings.access_token_expire_minutes*60, samesite="lax")
    return response

@app.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    cve_count = db.query(CVE).count()
    assessment_count = db.query(Assessment).count()
    kev_set, newest_kev = get_kev_data()
    local_cves = {c.cve_id for c in db.query(CVE.cve_id).all()}
    kev_hits = len(local_cves & kev_set)
    recent = db.query(CVE).order_by(CVE.created_at.desc()).limit(5).all()
    rows = ""
    for c in recent:
        kev_mark = ' <span class="kev">KEV</span>' if c.cve_id in kev_set else ""
        epss = get_epss(str(c.cve_id))
        epss_cls = "epss-high" if epss != "—" and float(epss) > 0.5 else ""
        rows += f"<tr><td><a href='/cve/{c.cve_id}'><strong>{c.cve_id}</strong></a>{kev_mark}</td><td>{c.description or '—'}</td><td class='{epss_cls}'>{epss}</td><td>{c.source or '—'}</td></tr>"
    kev_rows = "".join(
        f"<tr><td><a href='/cve/{v.get('cveID','')}'><strong>{v.get('cveID','')}</strong></a></td><td>{v.get('vulnerabilityName','')}</td><td>{v.get('dateAdded','')}</td></tr>"
        for v in newest_kev
    )
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Dashboard · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"dashboard")}<main>
    <div class="metrics">
        <div class="metric"><h3>CVEs Tracked</h3><div class="value">{cve_count}</div></div>
        <div class="metric danger"><h3>In CISA KEV</h3><div class="value">{kev_hits}</div><small>Live feed</small></div>
        <div class="metric warning"><h3>High EPSS</h3><div class="value">—</div><small>Phase 2</small></div>
        <div class="metric"><h3>Assessments</h3><div class="value">{assessment_count}</div></div>
    </div>
    <div class="card"><h2 style="margin-top:0">Newest CISA KEV Entries</h2>
    <table><tr><th>CVE</th><th>Name</th><th>Date Added</th></tr>{kev_rows or '<tr><td colspan="3">Unable to load KEV feed</td></tr>'}</table></div>
    <div class="card"><h2 style="margin-top:0">Recent Research</h2>
    <table><tr><th>CVE ID</th><th>Description</th><th>EPSS</th><th>Source</th></tr>{rows or '<tr><td colspan="4" style="text-align:center;color:var(--muted)">No CVEs yet.</td></tr>'}</table>
    <p style="margin-top:1rem"><a href="/cves" style="font-weight:600">Open CVE Research →</a></p></div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.get("/cve/{cve_id}", response_class=HTMLResponse)
def cve_detail(cve_id: str, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    cve = db.query(CVE).filter(CVE.cve_id == cve_id.upper()).first()
    if not cve:
        return RedirectResponse("/cves?error=CVE+not+found", status_code=303)
    kev_set, _ = get_kev_data()
    is_kev = cve.cve_id in kev_set
    epss = get_epss(str(cve.cve_id))
    notes = db.query(Evidence).filter(Evidence.cve_id == cve.cve_id).order_by(Evidence.created_at.desc()).all()
    assessments = db.query(Assessment).filter(Assessment.cve_id == cve.cve_id).order_by(Assessment.created_at.desc()).all()
    note_html = "".join(f'<div class="note">{n.note}<br><small>{n.created_by} · {n.created_at}</small></div>' for n in notes) or "<p style='color:var(--muted)'>No evidence notes.</p>"
    a_html = "".join(f'<div class="assessment"><strong>{a.risk_rating}</strong> · {a.exploitability or "—"}<br>{a.recommendation}<br><small>{a.created_by} · {a.created_at}</small></div>' for a in assessments) or "<p style='color:var(--muted)'>No assessments.</p>"
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>{cve.cve_id} · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"cves")}<main>
    <p><a href="/cves">← Back to CVE Research</a></p>
    <div class="card">
        <h2 style="margin-top:0">{cve.cve_id} {'<span class="kev">KEV</span>' if is_kev else ''}</h2>
        <p>{cve.description or 'No description'}</p>
        <p><strong>EPSS:</strong> <span class="{'epss-high' if epss != '—' and float(epss) > 0.5 else ''}">{epss}</span></p>
        <p><strong>Source:</strong> {cve.source or '—'}</p>
    </div>
    <div class="card"><h3 style="margin-top:0">Evidence Notes</h3>{note_html}</div>
    <div class="card"><h3 style="margin-top:0">Assessments</h3>{a_html}</div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.get("/evidence", response_class=HTMLResponse)
def evidence_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    search = request.query_params.get("search", "").strip()
    page = max(1, int(request.query_params.get("page", 1)))
    query = db.query(Evidence)
    if search:
        query = query.filter(Evidence.cve_id.ilike(f"%{search}%") | Evidence.note.ilike(f"%{search}%"))
    notes, total, pages = paginate(query.order_by(Evidence.created_at.desc()), page)
    note_html = ""
    for n in notes:
        actions = ""
        if user:
            actions = f'<a href="/evidence/edit/{n.id}" class="action-link edit-link">Edit</a><a href="/evidence/delete/{n.id}" class="action-link delete-link" onclick="return confirm(\'Delete this note?\')">Delete</a>'
        note_html += f'<div class="note"><strong><a href="/cve/{n.cve_id}">{n.cve_id}</a></strong> · {n.created_by or "analyst"} · {n.created_at}{actions}<br>{n.note}</div>'
    form = '''<div class="card"><h3 style="margin-top:0">Add Evidence Note</h3>
    <form method="post" action="/evidence">
        <div><label>CVE ID</label><input name="cve_id" required placeholder="CVE-YYYY-NNNN"></div>
        <div><label>Note</label><textarea name="note" rows="4" required></textarea></div>
        <button type="submit">Save Note</button>
    </form></div>''' if user else ""
    pager = pagination_html(page, pages, "/evidence", search)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Evidence · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"evidence")}<main><h2 style="margin-top:0">Evidence Repository <a href="/evidence/export" class="export-link">Export CSV</a>
    <form method="post" action="/evidence/import" enctype="multipart/form-data" style="display:inline;margin-left:1rem;">
        <input type="file" name="file" accept=".csv" required style="font-size:.9rem">
        <button type="submit" class="export-link" style="margin-left:.5rem; white-space:nowrap;">Import CSV</button>
    </form></h2>{form}
    <div class="card">
        <form method="get" action="/evidence" style="display:flex;gap:.75rem;align-items:end;margin-bottom:1rem;">
            <div style="flex:1;"><label>Search notes</label><input name="search" placeholder="CVE ID or note text" value="{search}"></div>
            <button type="submit">Search</button>
            <a href="/evidence">Clear</a>
        </form>
        <p style="color:var(--muted);font-size:.875rem;">{total} notes</p>
        <h3 style="margin-top:0">Notes</h3>{note_html or '<p style="color:var(--muted)">No matching notes.</p>'}
        {pager}
    </div></main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.get("/evidence/export")
def export_evidence(db: Session = Depends(get_db)):
    notes = db.query(Evidence).order_by(Evidence.created_at.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "cve_id", "note", "created_by", "created_at"])
    for n in notes:
        writer.writerow([n.id, n.cve_id, n.note, n.created_by or "", n.created_at])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=evidence_notes.csv"})

@app.post("/evidence")
def add_evidence(request: Request, cve_id: str = Form(...), note: str = Form(...), db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    cve_id = cve_id.strip().upper()
    if not is_valid_cve_id(cve_id):
        return RedirectResponse("/evidence?error=Invalid+CVE+ID+format", status_code=303)
    db.add(Evidence(cve_id=cve_id, note=note, created_by=user["username"]))
    db.commit()
    return RedirectResponse("/evidence", status_code=303)

@app.get("/evidence/edit/{note_id}", response_class=HTMLResponse)
def edit_evidence_form(note_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    note = db.query(Evidence).filter(Evidence.id == note_id).first()
    if not note: return RedirectResponse("/evidence", status_code=303)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Edit Note · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"evidence")}<main>
    <p><a href="/evidence">← Back to Evidence</a></p>
    <div class="card" style="max-width:720px">
        <h3 style="margin-top:0">Edit Evidence Note</h3>
        <form method="post" action="/evidence/edit/{note_id}">
            <div style="margin-bottom:1rem"><label>CVE ID</label><input name="cve_id" value="{note.cve_id}" required style="width:100%"></div>
            <div style="margin-bottom:1.25rem"><label>Note</label><textarea name="note" rows="6" required style="width:100%">{note.note}</textarea></div>
            <div style="display:flex;gap:.75rem">
                <button type="submit">Save Changes</button>
                <a href="/evidence" style="padding:.5rem 1rem;background:#444;color:white;text-decoration:none;border-radius:4px">Cancel</a>
            </div>
        </form>
    </div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.post("/evidence/edit/{note_id}")
def edit_evidence(note_id: int, request: Request, cve_id: str = Form(...), note: str = Form(...), db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    cve_id = cve_id.strip().upper()
    if not is_valid_cve_id(cve_id):
        return RedirectResponse(f"/evidence/edit/{note_id}?error=Invalid+CVE+ID+format", status_code=303)
    existing = db.query(Evidence).filter(Evidence.id == note_id).first()
    if existing:
        existing.cve_id = cve_id
        existing.note = note
        db.commit()
    return RedirectResponse("/evidence", status_code=303)

@app.get("/evidence/delete/{note_id}")
def delete_evidence(note_id: int, request: Request, db: Session = Depends(get_db)):
    if not get_current_user(request):
        return RedirectResponse("/login", status_code=303)
    note = db.query(Evidence).filter(Evidence.id == note_id).first()
    if note:
        db.delete(note)
        db.commit()
    return RedirectResponse("/evidence", status_code=303)

@app.get("/assessments", response_class=HTMLResponse)
def assessments_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    search = request.query_params.get("search", "").strip()
    page = max(1, int(request.query_params.get("page", 1)))
    query = db.query(Assessment)
    if search:
        query = query.filter(Assessment.cve_id.ilike(f"%{search}%") | Assessment.recommendation.ilike(f"%{search}%"))
    assessments, total, pages = paginate(query.order_by(Assessment.created_at.desc()), page)
    a_html = ""
    for a in assessments:
        cls = "assessment high" if a.risk_rating in ("Critical","High") else "assessment medium" if a.risk_rating=="Medium" else "assessment"
        actions = ""
        if user:
            actions = f'<a href="/assessments/edit/{a.id}" class="action-link edit-link">Edit</a><a href="/assessments/delete/{a.id}" class="action-link delete-link" onclick="return confirm(\'Delete this assessment?\')">Delete</a>'
        checkbox = f'<input type="checkbox" name="ids" value="{a.id}" style="margin-right:.5rem">' if user else ""
        a_html += f'<div class="{cls}">{checkbox}<strong><a href="/cve/{a.cve_id}">{a.cve_id}</a></strong> · {a.risk_rating} · {a.exploitability or "—"} · {a.created_by}{actions}<br>{a.recommendation}</div>'
    form = """<div class="card"><h3 style="margin-top:0">New Assessment</h3>
    <form method="post" action="/assessments">
        <div><label>CVE ID</label><input name="cve_id" required placeholder="CVE-YYYY-NNNN"></div>
        <div><label>Risk Rating</label>
            <select name="risk_rating" required>
                <option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option>
            </select></div>
        <div><label>Exploitability</label>
            <select name="exploitability">
                <option>Likely</option><option>Possible</option><option>Unlikely</option><option>Unknown</option>
            </select></div>
        <div><label>Recommendation</label><textarea name="recommendation" rows="4" required></textarea></div>
        <button type="submit">Save Assessment</button>
    </form></div>
    <div class="card"><h3 style="margin-top:0">Import Assessments</h3>
    <form method="post" action="/assessments/import" enctype="multipart/form-data">
        <div><label>CSV or Excel file</label><input type="file" name="file" accept=".csv,.xlsx" required></div>
        <p style="font-size:.875rem;color:var(--muted)">Columns: cve_id, risk_rating, recommendation, exploitability (optional)</p>
        <button type="submit">Import</button>
    </form></div>""" if user else ""
    pager = pagination_html(page, pages, "/assessments", search)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Assessments · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"assessments")}<main><h2 style="margin-top:0">Assessment & Decision Journal <a href="/assessments/export" class="export-link">Export CSV</a></h2>{form}
    <div class="card">
        <form method="get" action="/assessments" style="display:flex;gap:.75rem;align-items:end;margin-bottom:1rem;">
            <div style="flex:1;"><label>Search assessments</label><input name="search" placeholder="CVE ID or recommendation" value="{search}"></div>
            <button type="submit">Search</button>
            <a href="/assessments">Clear</a>
        </form>
        <p style="color:var(--muted);font-size:.875rem;">{total} assessments</p>
        <form method="post" action="/assessments/delete-selected" onsubmit="return confirm('Delete the selected assessments?')">
        {a_html or '<p style="color:var(--muted)">No matching assessments.</p>'}
        <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer"{(" disabled" if not user else "")}>Delete Selected</button>
        </form>
        {pager}
    </div></main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.get("/assessments/export")
def export_assessments(db: Session = Depends(get_db)):
    assessments = db.query(Assessment).order_by(Assessment.created_at.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "cve_id", "risk_rating", "exploitability", "recommendation", "created_by", "created_at"])
    for a in assessments:
        writer.writerow([a.id, a.cve_id, a.risk_rating, a.exploitability or "", a.recommendation, a.created_by or "", a.created_at])
    output.seek(0)
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=assessments.csv"})

@app.post("/assessments")
def add_assessment(request: Request, cve_id: str = Form(...), risk_rating: str = Form(...), recommendation: str = Form(...), exploitability: str = Form("Unknown"), db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    db.add(Assessment(cve_id=cve_id.strip().upper(), risk_rating=risk_rating, recommendation=recommendation, exploitability=exploitability, created_by=user["username"]))
    db.commit()
    return RedirectResponse("/assessments", status_code=303)

@app.get("/assessments/edit/{assessment_id}", response_class=HTMLResponse)
def edit_assessment_form(assessment_id: int, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    a = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if not a: return RedirectResponse("/assessments", status_code=303)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Edit Assessment · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"assessments")}<main>
    <p><a href="/assessments">← Back to Assessments</a></p>
    <div class="card" style="max-width:720px">
        <h3 style="margin-top:0">Edit Assessment</h3>
        <form method="post" action="/assessments/edit/{assessment_id}">
            <div style="margin-bottom:1rem"><label>CVE ID</label><input name="cve_id" value="{a.cve_id}" required style="width:100%"></div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-bottom:1rem">
                <div><label>Risk Rating</label>
                    <select name="risk_rating" required style="width:100%">
                        <option {"selected" if a.risk_rating=="Critical" else ""}>Critical</option>
                        <option {"selected" if a.risk_rating=="High" else ""}>High</option>
                        <option {"selected" if a.risk_rating=="Medium" else ""}>Medium</option>
                        <option {"selected" if a.risk_rating=="Low" else ""}>Low</option>
                        <option {"selected" if a.risk_rating=="Info" else ""}>Info</option>
                    </select></div>
                <div><label>Exploitability</label>
                    <select name="exploitability" style="width:100%">
                        <option {"selected" if a.exploitability=="Likely" else ""}>Likely</option>
                        <option {"selected" if a.exploitability=="Possible" else ""}>Possible</option>
                        <option {"selected" if a.exploitability=="Unlikely" else ""}>Unlikely</option>
                        <option {"selected" if a.exploitability=="Unknown" else ""}>Unknown</option>
                    </select></div>
            </div>
            <div style="margin-bottom:1.25rem"><label>Recommendation</label><textarea name="recommendation" rows="5" required style="width:100%">{a.recommendation}</textarea></div>
            <div style="display:flex;gap:.75rem">
                <button type="submit">Save Changes</button>
                <a href="/assessments" style="padding:.5rem 1rem;background:#444;color:white;text-decoration:none;border-radius:4px">Cancel</a>
            </div>
        </form>
    </div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.post("/assessments/edit/{assessment_id}")
def edit_assessment(assessment_id: int, request: Request, cve_id: str = Form(...), risk_rating: str = Form(...), recommendation: str = Form(...), exploitability: str = Form("Unknown"), db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user: return RedirectResponse("/login", status_code=303)
    existing = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if existing:
        existing.cve_id = cve_id.strip().upper()
        existing.risk_rating = risk_rating
        existing.recommendation = recommendation
        existing.exploitability = exploitability
        db.commit()
    return RedirectResponse("/assessments", status_code=303)

@app.get("/assessments/delete/{assessment_id}")
def delete_assessment(assessment_id: int, request: Request, db: Session = Depends(get_db)):
    if not get_current_user(request):
        return RedirectResponse("/login", status_code=303)
    assessment = db.query(Assessment).filter(Assessment.id == assessment_id).first()
    if assessment:
        db.delete(assessment)
        db.commit()
    return RedirectResponse("/assessments", status_code=303)

@app.get("/status", response_class=HTMLResponse)
def status_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    try:
        db.execute(text("SELECT 1"))
        db_status, color = "Connected", "var(--accent)"
    except Exception:
        db_status, color = "Error", "var(--danger)"
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Status · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"status")}<main>
    <div class="card"><h2 style="margin-top:0">System Status</h2>
    <p>Application: <strong style="color:var(--accent)">Online</strong></p>
    <p>Database: <strong style="color:{color}">{db_status}</strong></p>
    <p>Phase: 1 Foundation</p></div>
    </main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.get("/cves", response_class=HTMLResponse)
def list_cves(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request)
    error = request.query_params.get("error", "")
    success = request.query_params.get("success", "")
    search = request.query_params.get("search", "").strip()
    page = max(1, int(request.query_params.get("page", 1)))
    kev_set, _ = get_kev_data()
    query = db.query(CVE)
    if search:
        query = query.filter((CVE.cve_id.ilike(f"%{search}%")) | (CVE.description.ilike(f"%{search}%")))
    cves, total, pages = paginate(query.order_by(CVE.created_at.desc()), page)
    rows = ""
    for c in cves:
        kev_mark = ' <span class="kev">KEV</span>' if c.cve_id in kev_set else ""
        epss = get_epss(str(c.cve_id))
        epss_cls = "epss-high" if epss != "—" and float(epss) > 0.5 else ""
        delete_link = f'<a href="/cves/delete/{c.id}" style="color:var(--danger)" onclick="return confirm(\'Delete {c.cve_id}?\')">Delete</a>' if user else "—"
        rows += f"<tr><td><a href='/cve/{c.cve_id}'><strong>{c.cve_id}</strong></a>{kev_mark}</td><td>{c.description or '—'}</td><td class='{epss_cls}'>{epss}</td><td>{c.source or '—'}</td><td>{delete_link}</td></tr>"
    form_html = f'''<div class="card"><h3 style="margin-top:0">Add New CVE</h3>
    {'<p class="error">'+error+'</p>' if error else ''}
    {'<p class="success">'+success+'</p>' if success else ''}
    <form method="post" action="/cves">
        <div><label>CVE ID</label><input name="cve_id" required placeholder="CVE-YYYY-NNNN"></div>
        <div><label>Description</label><textarea name="description" rows="3"></textarea></div>
        <div><label>Source</label><input name="source" value="manual"></div>
        <button type="submit">Add CVE</button>
    </form></div>''' if user else '<div class="card"><p style="color:var(--muted)">Log in to add or manage CVEs.</p></div>'
    pager = pagination_html(page, pages, "/cves", search)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>CVE Research · Wardline Aegis VRX</title>{STYLE}</head><body>
    {header_html()}{nav_html(user,"cves")}<main><h2 style="margin-top:0">CVE Research</h2>{form_html}
    <div class="card">
        <form method="get" action="/cves" style="display:flex;gap:.75rem;align-items:end;flex-wrap:wrap">
            <div style="flex:1;min-width:250px"><label>Search</label><input name="search" placeholder="CVE ID or description" value="{search}"></div>
            <button type="submit">Search</button>
            <a href="/cves">Clear</a>
        </form>
        <p style="color:var(--muted);font-size:.875rem;">{total} CVEs</p>
        <table><tr><th>CVE ID</th><th>Description</th><th>EPSS</th><th>Source</th><th>Actions</th></tr>
        {rows or '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:2rem">No CVEs found.</td></tr>'}
        </table>
        {pager}
    </div></main><footer>Wardline Aegis VRX · Phase 1 Foundation Complete</footer></body></html>"""

@app.post("/cves")
def create_cve(request: Request, cve_id: str = Form(...), description: str = Form(""), source: str = Form("manual"), db: Session = Depends(get_db)):
    if not get_current_user(request):
        return RedirectResponse("/cves?error=You+must+be+logged+in", status_code=303)
    cve_id = cve_id.strip().upper()
    if not is_valid_cve_id(cve_id):
        return RedirectResponse("/cves?error=Invalid+CVE+ID+format", status_code=303)
    if db.query(CVE).filter(CVE.cve_id == cve_id).first():
        return RedirectResponse("/cves?error=CVE+already+exists", status_code=303)
    db.add(CVE(cve_id=cve_id, description=description, source=source))
    db.commit()
    return RedirectResponse(f"/cves?success=CVE+{cve_id}+added", status_code=303)

@app.get("/cves/delete/{cve_db_id}")
def delete_cve(cve_db_id: int, request: Request, db: Session = Depends(get_db)):
    if not get_current_user(request):
        return RedirectResponse("/cves?error=Login+required", status_code=303)
    cve = db.query(CVE).filter(CVE.id == cve_db_id).first()
    if cve:
        db.delete(cve)
        db.commit()
        return RedirectResponse(f"/cves?success=CVE+{cve.cve_id}+deleted", status_code=303)
    return RedirectResponse("/cves?error=Not+found", status_code=303)

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}

@app.post("/evidence/import")
async def import_evidence(file: UploadFile = File(...), db: Session = Depends(get_db)):
    content = await file.read()
    filename = (file.filename or "").lower()

    rows = []
    if filename.endswith(".csv"):
        decoded = content.decode("utf-8")
        reader = csv.DictReader(StringIO(decoded))
        rows = list(reader)
    elif filename.endswith(".xlsx"):
        df = pd.read_excel(StringIO(content.decode("latin-1")) if False else __import__("io").BytesIO(content))
        rows = df.to_dict(orient="records")
    else:
        return RedirectResponse("/evidence?error=unsupported", status_code=303)

    for row in rows:
        cve = str(row.get("cve_id") or "").strip()
        if not cve or cve.lower() == "nan":
            continue
        note_text = str(row.get("note") or row.get("content") or "Imported note").strip()
        note = Evidence(cve_id=cve, note=note_text)
        db.add(note)
    db.commit()
    return RedirectResponse("/evidence", status_code=303)

@app.post("/assessments/import")

@app.post("/assessments/import")
async def import_assessments(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)

    content = await file.read()
    filename = (file.filename or "").lower()
    rows = []

    try:
        if filename.endswith(".xlsx"):
            import pandas as pd
            from io import BytesIO
            df = pd.read_excel(BytesIO(content))
            rows = df.to_dict(orient="records")
        else:
            # Assume CSV
            decoded = content.decode("utf-8")
            reader = csv.DictReader(StringIO(decoded))
            rows = list(reader)
    except Exception as e:
        return RedirectResponse("/assessments?error=Import+failed", status_code=303)

    for row in rows:
        cve_id = str(row.get("cve_id") or "").strip().upper()
        if not cve_id or cve_id == "NAN":
            continue
        assessment = Assessment(
            cve_id=cve_id,
            risk_rating=str(row.get("risk_rating") or "Medium").strip(),
            recommendation=str(row.get("recommendation") or "").strip(),
            exploitability=str(row.get("exploitability") or "Unknown").strip(),
            created_by=user["username"]
        )
        db.add(assessment)
    db.commit()
    return RedirectResponse("/assessments?success=Imported", status_code=303)

@app.post("/assessments/delete-selected")
def delete_selected_assessments(request: Request, ids: list[int] = Form(...), db: Session = Depends(get_db)):
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if ids:
        db.query(Assessment).filter(Assessment.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assessments", status_code=303)
