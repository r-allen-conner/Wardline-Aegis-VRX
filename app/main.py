from fastapi.staticfiles import StaticFiles
from pathlib import Path
from fastapi import FastAPI, Depends, Form, HTTPException, Query, Request, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, JSONResponse
from sqlalchemy.orm import Session
from app.database import get_db, engine, Base
from app.import_templates import get_template_choices, get_mapping
import os
import feedparser
import requests
import csv
import io
from openpyxl import load_workbook, Workbook
from urllib.parse import quote
from html import escape as html_escape
from app.models import User, CVE, Evidence, Assessment, Asset, Finding, ExceptionRequest
from app.services import ssvc_views



def nav_active(path: str, current: str) -> str:
    return "active" if path == current else ""

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)


BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
os.makedirs("data", exist_ok=True)
Base.metadata.create_all(bind=engine)

# Add the "disabled" column to databases created before it existed
from sqlalchemy import inspect as sa_inspect, text as sa_text
if "disabled" not in [c["name"] for c in sa_inspect(engine).get_columns("users")]:
    with engine.begin() as conn:
        conn.execute(sa_text("ALTER TABLE users ADD COLUMN disabled BOOLEAN NOT NULL DEFAULT FALSE"))
if "mission_impact" not in [c["name"] for c in sa_inspect(engine).get_columns("assets")]:
    with engine.begin() as conn:
        conn.execute(sa_text("ALTER TABLE assets ADD COLUMN mission_impact VARCHAR"))

sessions = {}

from app.nav import install_nav
install_nav(app, sessions)

from app.security import install_security, locked, failed, cleared
install_security(app)

@app.middleware("http")
async def admin_only_delete(request: Request, call_next):
    if "/delete" in request.url.path:
        username = sessions.get(request.cookies.get("session"))
        if username:
            db = next(get_db())
            try:
                user = db.query(User).filter(User.username == username).first()
                if not user or user.role != "admin":
                    return HTMLResponse("Only an admin can delete records.", status_code=403)
            finally:
                db.close()
    return await call_next(request)
ADMIN_USER = "admin"
ADMIN_PASS = "change-me-now"

KEV_FEEDS = [("CISA KEV", "https://www.cisa.gov/cybersecurity-advisories/all.xml")]
NEWS_FEEDS = [("Bleeping Computer", "https://www.bleepingcomputer.com/feed/")]

def get_rss_items(feeds, limit=8):
    items = []
    for name, url in feeds:
        try:
            feed = feedparser.parse(url)
            for entry in feed.entries[:6]:
                # Keep only the date tokens so the time (and trailing "1") never appears
                raw = (entry.get("published") or "").strip()
                parts = raw.split()
                published = " ".join(parts[:4]) if len(parts) >= 4 else raw[:16]

                items.append({
                    "source": name,
                    "title": entry.get("title", "No title"),
                    "link": entry.get("link", "#"),
                    "published": published,
                })
        except Exception:
            continue
    return items[:limit]

def enrich_cve(cve_id: str) -> dict:
    result = {"description": None, "cvss_score": None, "severity": None,
              "published": None, "last_modified": None, "kev": False, "epss": None}
    try:
        r = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=10)
        if r.status_code == 200:
            data = r.json()
            if data.get("vulnerabilities"):
                vuln = data["vulnerabilities"][0]["cve"]
                result["description"] = vuln.get("descriptions", [{}])[0].get("value")
                result["published"] = vuln.get("published")
                result["last_modified"] = vuln.get("lastModified")
                metrics = vuln.get("metrics", {})
                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0]["cvssData"]
                    result["cvss_score"] = cvss.get("baseScore")
                    result["severity"] = cvss.get("baseSeverity")
        kev = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=10)
        if kev.status_code == 200:
            for item in kev.json().get("vulnerabilities", []):
                if item.get("cveID") == cve_id:
                    result["kev"] = True
                    break
        epss = requests.get(f"https://api.first.org/data/v1/epss?cve={cve_id}", timeout=8)
        if epss.status_code == 200:
            epss_data = epss.json().get("data", [])
            if epss_data:
                result["epss"] = float(epss_data[0].get("epss", 0))
    except Exception:
        pass
    return result

def require_auth(request: Request):
    sid = request.cookies.get("session")
    if not sid or sid not in sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return sessions[sid]

def generate_csv(rows, headers):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=headers)
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    output.seek(0)
    return output.getvalue()

def generate_xlsx(rows, headers, sheet_name="Sheet1"):
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name
    ws.append(headers)
    for row in rows:
        ws.append([row.get(h) for h in headers])
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return output

KEYWORDS = ["windows", "linux", "ubuntu", "debian", "centos", "redhat", "rhel", "macos", "apple",
            "cisco", "vmware", "oracle", "apache", "nginx", "microsoft", "office", "exchange",
            "chrome", "firefox", "adobe", "java", "python", "docker", "kubernetes"]

def find_matching_assets(cve: CVE, assets: list) -> list:
    if not cve.description:
        return []
    desc = cve.description.lower()
    matches = []
    for a in assets:
        fields = " ".join([a.os or "", a.hostname or "", a.notes or ""]).lower()
        for kw in KEYWORDS:
            if kw in desc and kw in fields:
                matches.append(a)
                break
    return matches

def find_matching_cves(asset: Asset, cves: list) -> list:
    fields = " ".join([asset.os or "", asset.hostname or "", asset.notes or ""]).lower()
    if not fields.strip():
        return []
    matches = []
    for c in cves:
        if not c.description:
            continue
        desc = c.description.lower()
        for kw in KEYWORDS:
            if kw in fields and kw in desc:
                matches.append(c)
                break
    return matches

def flash_html(msg: str | None, error: str | None) -> str:
    if error:
        return f'''<div class="alert alert-error">{error}</div>'''
    if msg:
        return f'''<div class="alert alert-success">{msg}</div>'''
    return ""

@app.get("/login", response_class=HTMLResponse)
def login_page(error: str = Query(""), msg: str = Query("")):
    from html import escape
    note = f'<p style="color:#ff7b72">{escape(error or msg)}</p>' if error or msg else ""
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Login · Wardline Aegis VRX</title>
        <style>
            :root {
                --bg: #0f1218;
                --surface: #1a1f2a;
                --border: #2d3444;
                --text: #e8eaed;
                --muted: #9aa3b5;
                --accent: #4d8eff;
                --accent-hover: #3a7aed;
            }
            body {
                margin: 0;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                background: var(--bg);
                color: var(--text);
                display: flex;
                align-items: center;
                justify-content: center;
                min-height: 100vh;
            }
            .login-card {
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 12px;
                padding: 2.5rem 2rem;
                width: 100%;
                max-width: 380px;
                box-shadow: 0 8px 32px rgba(0,0,0,0.3);
            }
            h2 { margin: 0 0 1.5rem; font-size: 1.5rem; font-weight: 600; }
            input {
                width: 100%;
                padding: 0.75rem 1rem;
                margin: 0.5rem 0;
                background: #12161e;
                border: 1px solid var(--border);
                border-radius: 8px;
                color: var(--text);
                font-size: 0.95rem;
            }
            input:focus { outline: none; border-color: var(--accent); }
            button {
                width: 100%;
                padding: 0.8rem;
                margin-top: 1rem;
                background: var(--accent);
                color: #fff;
                border: none;
                border-radius: 8px;
                font-weight: 600;
                font-size: 0.95rem;
                cursor: pointer;
            }
            button:hover { background: var(--accent-hover); }
        </style>
    </head>
    <body>
        <div class="login-card">
            <h2>Wardline Aegis VRX</h2>
            <!--note--><form method="post" action="/login">
                <input name="username" placeholder="Username" required autofocus>
                <input name="password" type="password" placeholder="Password" required>
                <button type="submit">Sign in</button>
            </form>
        </div>
    </body>
    </html>
    """.replace("<!--note-->", note)

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    key = (username.lower(), request.client.host if request.client else "")
    if locked(key):
        return RedirectResponse("/login?error=" + quote("Too many failed attempts. Wait 15 minutes."), status_code=303)
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    user = db.query(User).filter(User.username == username).first()
    if user and not user.disabled and pwd_context.verify(password, user.hashed_password):
        sid = os.urandom(16).hex()
        cleared(key)
        sessions[sid] = username
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie("session", sid, httponly=True, samesite="strict")
        return resp
    failed(key)
    return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)

@app.get("/logout")
def logout(request: Request):
    sid = request.cookies.get("session")
    if sid in sessions:
        del sessions[sid]
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("session")
    return resp

@app.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_count = db.query(CVE).count()
    evidence_count = db.query(Evidence).count()
    assessment_count = db.query(Assessment).count()
    asset_count = db.query(Asset).count()

    briefing_items = get_rss_items(KEV_FEEDS, limit=5)
    briefing_html = "".join(
        f'''<div class="brief-item">
            <a href="{i["link"]}" target="_blank">{i["title"]}</a>
            <div class="brief-meta">{i["source"]} · {i["published"]}</div>
        </div>'''
        for i in briefing_items
    ) or '<div class="brief-item">No KEV items available</div>'

    rss = get_rss_items(NEWS_FEEDS, limit=8)
    rss_html = "".join(
        f'<div class="rss-item"><a href="{i["link"]}" target="_blank">{i["title"]}</a><div class="rss-meta">{i["source"]} · {i["published"]}</div></div>'
        for i in rss
    ) or "<p class='muted'>No news items available</p>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            :root {{
                --bg: #0f1218;
                --surface: #1a1f2a;
                --surface-alt: #222836;
                --border: #2d3444;
                --text: #e8eaed;
                --muted: #9aa3b5;
                --accent: #4d8eff;
                --accent-hover: #3a7aed;
                --success: #2ea043;
                --error: #d73a49;
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, sans-serif;
                background: var(--bg);
                color: var(--text);
                line-height: 1.5;
            }}
            header {{
                background: var(--surface);
                border-bottom: 1px solid var(--border);
                padding: 0.85rem 2rem;
                display: flex;
                align-items: center;
                justify-content: space-between;
                position: sticky;
                top: 0;
                z-index: 10;
            }}
            .brand h1 {{
                margin: 0;
                font-size: 1.25rem;
                font-weight: 650;
                letter-spacing: -0.02em;
            }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{
                color: var(--muted);
                text-decoration: none;
                margin-left: 1.75rem;
                font-size: 0.92rem;
                font-weight: 500;
            }}
            nav a:hover {{ color: var(--text); }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
                padding: 2rem 1.5rem 4rem;
            }}
            h2 {{
                margin: 0 0 1.25rem;
                font-size: 1.35rem;
                font-weight: 600;
            }}
            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 1rem;
                margin: 1.5rem 0 2.5rem;
            }}
            .card {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1.5rem 1rem;
                text-align: center;
            }}
            .card h3 {{
                margin: 0;
                font-size: 2.1rem;
                font-weight: 700;
                color: var(--accent);
            }}
            .card p {{
                margin: 0.35rem 0 0;
                color: var(--muted);
                font-size: 0.9rem;
            }}
            .section {{
                margin-top: 2.75rem;
            }}
            .section h2 {{
                margin-bottom: 1rem;
                font-size: 1.15rem;
            }}
            .briefing, .rss-item {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 0.5rem 1rem;
            }}
            .brief-item, .rss-item {{
                padding: 0.85rem 0;
                border-bottom: 1px solid var(--border);
            }}
            .brief-item:last-child, .rss-item:last-child {{ border-bottom: none; }}
            .brief-item a, .rss-item a {{
                color: var(--text);
                text-decoration: none;
                font-weight: 500;
                display: block;
            }}
            .brief-item a:hover, .rss-item a:hover {{ color: var(--accent); }}
            .brief-meta, .rss-meta {{
                color: var(--muted);
                font-size: 0.8rem;
                margin-top: 0.2rem;
            }}
            .threat-links {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                gap: 0.75rem;
            }}
            .threat-link {{
                display: block;
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1rem;
                text-align: center;
                text-decoration: none;
                color: var(--text);
                font-weight: 500;
                font-size: 0.9rem;
                transition: all 0.15s;
            }}
            .threat-link:hover {{
                border-color: var(--accent);
                color: var(--accent);
                background: var(--surface-alt);
            }}
            .muted {{ color: var(--muted); }}
            .alert {{
                padding: 0.85rem 1.1rem;
                border-radius: 8px;
                margin: 1rem 0 1.5rem;
                font-size: 0.92rem;
            }}
            .alert-success {{
                background: rgba(46, 160, 67, 0.12);
                border: 1px solid rgba(46, 160, 67, 0.4);
                color: #7ee787;
            }}
            .alert-error {{
                background: rgba(215, 58, 73, 0.12);
                border: 1px solid rgba(215, 58, 73, 0.4);
                color: #ff7b72;
            }}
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
            <h2>Dashboard</h2>
            <p style="color:var(--muted);font-size:0.85rem;margin-bottom:1rem;">Last updated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</p>
            <div class="cards">
                <div class="card"><h3>{cve_count}</h3><p>CVEs Tracked</p></div>
                <div class="card"><h3>{asset_count}</h3><p>Assets</p></div>
                <div class="card"><h3>{evidence_count}</h3><p>Evidence Notes</p></div>
                <div class="card"><h3>{assessment_count}</h3><p>Assessments</p></div>
            </div>
            {ssvc_views.dashboard_cards(db)}

            <div class="section">
                <h2>Morning Briefing <span class="muted" style="font-weight:normal;font-size:0.85rem;">(Known Exploited — CISA KEV)</span></h2>
                <div class="briefing">
                    {briefing_html}
                </div>
            </div>

            <div class="section">
                <h2>Latest Vulnerability Intelligence <span class="muted" style="font-weight:normal;font-size:0.85rem;">(News &amp; Trending)</span></h2>
                {rss_html}
            </div>

            <div class="section">
                <h2>Threat Intelligence Sources</h2>
                <div class="threat-links">
                    <a class="threat-link" href="https://nvd.nist.gov/" target="_blank">NVD</a>
                    <a class="threat-link" href="https://www.cve.org/" target="_blank">CVE.org</a>
                    <a class="threat-link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank">CISA KEV</a>
                    <a class="threat-link" href="https://otx.alienvault.com/" target="_blank">AlienVault OTX</a>
                    <a class="threat-link" href="https://threatmap.checkpoint.com/" target="_blank">Check Point Map</a>
                    <a class="threat-link" href="https://www.ransomware.live/" target="_blank">Ransomware.live</a>
                    <a class="threat-link" href="https://urlhaus.abuse.ch/" target="_blank">abuse.ch</a>
                </div>
            </div>
        </div>
    </body>
    </html>
    """

@app.get("/cves", response_class=HTMLResponse)
def cves_list(request: Request, q: str = Query(""), msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    query = db.query(CVE).order_by(CVE.created_at.desc())
    if q:
        query = query.filter((CVE.cve_id.ilike(f"%{q}%")) | (CVE.description.ilike(f"%{q}%")))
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
            match_text = f'<span title="Matched on hostname/OS/CPE heuristics">{match_text}</span>'
        else:
            match_text = '<span class="muted">None</span>'
        rows += (
            f'<tr><td><input type="checkbox" name="ids" value="{c.cve_id}"></td><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{c.cve_id}" target="_blank">{c.cve_id}</a></td>'
            f'<td>{(c.description or "")[:140]}</td><td>{c.severity or "-"}</td><td>{c.cvss_score or "-"}</td>'
            f'<td>{"Yes" if c.kev else "No"}</td><td>{ssvc_views.cell(latest, c.cve_id)}</td><td>{c.epss or "-"}</td>'
            f'<td style="font-size:0.85rem;">{match_text}</td><td>{c.created_at}</td>'
            f'<td><a href="/ai/exploitability/{c.cve_id}" style="color:var(--accent);">Assess</a> · <a href="/cves/delete/{c.cve_id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this CVE?\')">Delete</a></td></tr>'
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
                    <input type="text" name="q" value="{q}" placeholder="Search CVE or description..." style="min-width:280px;">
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

@app.post("/cves/add")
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


@app.get("/cves/delete/{cve_id}")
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


@app.post("/cves/delete-selected")
def delete_selected_cves(request: Request, ids: list[str] = Form([]), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if ids:
        db.query(CVE).filter(CVE.cve_id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/cves?msg=Selected+CVEs+deleted", status_code=303)

@app.get("/assets", response_class=HTMLResponse)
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
            f"<tr><td><input type='checkbox' name='ids' value='{a.id}'></td><td>{a.hostname or '-'}</td><td>{a.ip or '-'}</td><td>{a.os or '-'}</td>"
            f"<td>{a.owner or '-'}</td><td>{a.criticality or '-'}</td><td>{a.source or '-'}</td>"
            f"<td style='font-size:0.85rem;'>{match_text}</td><td><a href='/assets/delete/{a.id}' style='color:#ff7b72;' onclick=\"return confirm('Delete this asset?')\">Delete</a></td></tr>"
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

@app.post("/assets/import")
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


@app.get("/assets/delete/{asset_id}")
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

@app.get("/evidence", response_class=HTMLResponse)
def evidence_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    notes = db.query(Evidence).order_by(Evidence.created_at.desc()).limit(50).all()
    rows = "".join(
        f'<tr><td><input type="checkbox" name="ids" value="{n.id}"></td><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{n.cve_id}" target="_blank">{n.cve_id}</a></td><td>{n.note[:160]}</td><td>{n.created_by or "-"}</td><td>{n.created_at}</td><td><a href="/evidence/delete/{n.id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this note?\')">Delete</a></td></tr>'
        for n in notes
    ) or "<tr><td colspan='4' class='muted'>No evidence yet</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Evidence · Wardline Aegis VRX</title>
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
            input, textarea {{
                width: 100%;
                padding: 0.7rem 0.9rem;
                margin: 0.4rem 0 0.8rem;
                background: #12161e;
                border: 1px solid var(--border);
                border-radius: 8px;
                color: var(--text);
                font-size: 0.92rem;
            }}
            input:focus, textarea:focus {{ outline: none; border-color: var(--accent); }}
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
            <h1>Evidence Notes</h1>
            {flash_html(msg, error)}
            <form method="post" action="/evidence">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required>
                <textarea name="note" rows="4" placeholder="Evidence note" required></textarea>
                <input name="created_by" placeholder="Your name" required>
                <button type="submit">Add Evidence</button>
            </form>
            <div class="export-links">
                <a href="/export/evidence?format=csv">Export CSV</a>
                <a href="/export/evidence?format=xlsx">Export XLSX</a>
            </div>
            <form method="post" action="/evidence/delete-selected" onsubmit="return confirm('Delete the selected notes?')" style="background:transparent;border:none;padding:0;margin:0;max-width:none;">
            <table>
                <tr><th></th><th>CVE</th><th>Note</th><th>By</th><th>When</th><th>Action</th></tr>
                {rows}
            </table>
            <button type="submit" style="margin-top:1rem;background:#c0392b;color:white;border:none;padding:.5rem 1rem;border-radius:4px;cursor:pointer">Delete Selected</button>
            </form>
            </table>
        </div>
    </body>
    </html>
    """

@app.post("/evidence")
def evidence_create(request: Request, cve_id: str = Form(...), note: str = Form(...), created_by: str = Form(...), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        return RedirectResponse("/evidence?error=CVE+ID+must+start+with+CVE-", status_code=303)
    if not db.query(CVE).filter(CVE.cve_id == cve_id).first():
        data = enrich_cve(cve_id)
        db.add(CVE(cve_id=cve_id, description=data["description"] or "Auto-created", kev=data["kev"], epss=data["epss"], cvss_score=data["cvss_score"], severity=data["severity"]))
    db.add(Evidence(cve_id=cve_id, note=note, created_by=created_by))
    db.commit()
    return RedirectResponse(f"/evidence?msg=Evidence+added+for+{quote(cve_id)}", status_code=303)


@app.get("/evidence/delete/{note_id}")
def delete_evidence(request: Request, note_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    n = db.query(Evidence).filter(Evidence.id == note_id).first()
    if n:
        db.delete(n)
        db.commit()
    return RedirectResponse("/evidence?msg=Evidence+deleted", status_code=303)

@app.get("/assessments", response_class=HTMLResponse)
def assessments_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Assessment).order_by(Assessment.created_at.desc()).limit(50).all()
    assets = db.query(Asset).order_by(Asset.hostname).all()
    asset_options = "".join(f'<option value="{a.id}">{a.hostname or a.ip or a.id} ({a.ip or "-"})</option>' for a in assets)
    rows = "".join(
        f'<tr><td><input type="checkbox" name="ids" value="{a.id}"></td><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{a.cve_id}" target="_blank">{a.cve_id}</a></td><td>{a.risk_rating}</td><td>{a.status or "Open"}</td><td>{a.decision or "-"}</td><td>{a.recommendation[:100]}</td><td>{a.created_by or "-"}</td><td>{a.created_at}</td><td><a href="/assessments/delete/{a.id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this assessment?\')">Delete</a></td></tr>'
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

@app.post("/assessments")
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

@app.get("/export/cves")
def export_cves(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cves = db.query(CVE).all()
    headers = ["cve_id", "description", "cvss_score", "severity", "published", "last_modified", "kev", "epss", "created_at"]
    rows = [{
        "cve_id": c.cve_id,
        "description": c.description or "",
        "cvss_score": c.cvss_score,
        "severity": c.severity or "",
        "published": c.published or "",
        "last_modified": c.last_modified or "",
        "kev": "Yes" if c.kev else "No",
        "epss": c.epss,
        "created_at": str(c.created_at),
    } for c in cves]
    latest = ssvc_views.latest_decisions(db)
    headers += ssvc_views.COLUMNS
    for row in rows:
        row.update(ssvc_views.export_columns(latest.get(row["cve_id"])))
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "CVEs")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=cves.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=cves.csv"})

@app.get("/export/assets")
def export_assets(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    assets = db.query(Asset).all()
    headers = ["hostname", "ip", "os", "owner", "criticality", "source", "notes", "created_at"]
    rows = [{
        "hostname": a.hostname or "",
        "ip": a.ip or "",
        "os": a.os or "",
        "owner": a.owner or "",
        "criticality": a.criticality or "",
        "source": a.source or "",
        "notes": a.notes or "",
        "created_at": str(a.created_at),
    } for a in assets]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Assets")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=assets.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=assets.csv"})

@app.get("/export/evidence")
def export_evidence(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    notes = db.query(Evidence).all()
    headers = ["cve_id", "note", "created_by", "created_at"]
    rows = [{
        "cve_id": n.cve_id,
        "note": n.note or "",
        "created_by": n.created_by or "",
        "created_at": str(n.created_at),
    } for n in notes]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Evidence")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=evidence.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=evidence.csv"})

@app.get("/export/assessments")
def export_assessments(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Assessment).all()
    headers = ["cve_id", "risk_rating", "recommendation", "exploitability", "created_by", "created_at"]
    rows = [{
        "cve_id": a.cve_id,
        "risk_rating": a.risk_rating or "",
        "recommendation": a.recommendation or "",
        "exploitability": a.exploitability or "",
        "created_by": a.created_by or "",
        "created_at": str(a.created_at),
    } for a in items]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Assessments")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=assessments.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=assessments.csv"})

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}

# ---------------------------------------------------------------------------
# Findings (CTEM remediation tracking)
# ---------------------------------------------------------------------------
from app.services.prioritization import calculate_priority
from datetime import datetime, timedelta


@app.get("/assessments/delete/{assessment_id}")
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

@app.get("/findings", response_class=HTMLResponse)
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
    asset_options = "".join(f'<option value="{a.id}">{a.hostname or a.ip or a.id}</option>' for a in assets)
    rows = "".join(
        f'<tr><td><input type="checkbox" name="ids" value="{f.id}"></td>'
        f'<td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{f.cve_id}" target="_blank">{f.cve_id}</a></td>'
        f'<td>{f.asset.hostname if f.asset else "-"}</td>'
        f'<td>{f.severity or "-"}</td>'
        f'<td><b>{f.priority_info["kev_label"]}</b></td><td>{ssvc_views.cell(latest, f.cve_id)}</td><td>{f.priority_info["sla_status"]}</td>'
        f'<td>{f.status or "Open"}</td>'
        f'<td>{f.owner or "-"}</td>'
        f'<td>{f.due_date.strftime("%Y-%m-%d") if f.due_date else "-"}</td>'
        f'<td>{f.source or "Manual"}</td>'
        f'<td>{f.verification_method or "-"}</td>'
        f'<td>{(f.evidence_summary or "-")[:40]}</td>'
        f'<td><a href="/ai/exploitability/{f.cve_id}" style="color:var(--accent);">Assess</a> · <a href="/ai/writeup/{f.id}" style="color:var(--accent);">Write-up</a> · <a href="/findings/{f.id}/verify" style="color:var(--accent);">Verify</a> · <a href="/findings/delete/{f.id}" style="color:#ff7b72;" onclick="return confirm(\'Delete this finding?\')">Delete</a></td>'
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

@app.post("/findings")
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

# ---------------------------------------------------------------------------
# Findings (CTEM remediation tracking)
# ---------------------------------------------------------------------------
from app.services.prioritization import calculate_priority
from datetime import datetime, timedelta






@app.get("/findings/{finding_id}/verify", response_class=HTMLResponse)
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
        <h2>Verify Finding {f.cve_id}</h2>
        <form method="post" action="/findings/{f.id}/verify">
            <select name="verification_method">
                <option value="Tenable Rescan">Tenable Rescan</option>
                <option value="NodeZero Retest">NodeZero Retest</option>
                <option value="Compensating Control">Compensating Control</option>
                <option value="Other">Other</option>
            </select>
            <textarea name="evidence_summary" rows="3" placeholder="Evidence summary">{f.evidence_summary or ""}</textarea>
            <button type="submit">Mark as Verified</button>
        </form>
        <p><a href="/findings" style="color:#4d8eff;">Back to Findings</a></p>
    </body></html>
    """

@app.post("/findings/{finding_id}/verify")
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

# ---------------------------------------------------------------------------
# Exception Requests (risk acceptance workflow)
# ---------------------------------------------------------------------------

@app.get("/findings/delete/{finding_id}")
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


@app.post("/findings/delete-selected")
def delete_selected_findings(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if ids:
        db.query(Finding).filter(Finding.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/findings?msg=Selected+findings+deleted", status_code=303)

@app.get("/exceptions", response_class=HTMLResponse)
def exceptions_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).limit(100).all()
    findings = db.query(Finding).order_by(Finding.id.desc()).limit(50).all()
    finding_options = "".join(f'<option value="{f.id}">{f.cve_id} — {f.asset.hostname if f.asset else "no asset"}</option>' for f in findings)
    rows = "".join(
        f'<tr>'
        f'<td><input type="checkbox" name="ids" value="{e.id}" form="bulk"></td>'
        f'<td>{e.cve_id or (e.finding.cve_id if e.finding else "-")}</td>'
        f'<td>{e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else "-")}</td>'
        f'<td>{e.status}</td>'
        f'<td>{e.risk_owner or "-"}</td>'
        f'<td>{e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "-"}</td>'
        f'<td>{e.created_by or "-"}</td>'
        f'<td>{html_escape(e.approved_by or "-")}</td>'
        f'<td>'
        f'<div style="display:flex; gap:0.4rem; align-items:center; flex-wrap:wrap;">'
        f'<form method="post" action="/exceptions/{e.id}/approve" style="display:inline; margin:0; padding:0; background:none; border:none; max-width:none;"><button type="submit" style="padding:0.35rem 0.7rem; font-size:0.78rem; background:#238636; border:none; border-radius:6px; color:#fff; cursor:pointer;">Approve</button></form>'
        f'<form method="post" action="/exceptions/{e.id}/deny" style="display:inline; margin:0; padding:0; background:none; border:none; max-width:none;"><button type="submit" style="padding:0.35rem 0.7rem; font-size:0.78rem; background:#da3633; border:none; border-radius:6px; color:#fff; cursor:pointer;">Deny</button></form>'
        f'<a href="/exceptions/delete/{e.id}" style="color:#ff7b72; font-size:0.82rem; text-decoration:none; margin-left:0.25rem;" onclick="return confirm(\'Delete this exception?\')">Delete</a>'
        f'<a href="/justification?cve_id={e.cve_id or ""}&rationale={e.rationale or ""}&compensating_controls={e.compensating_controls or ""}" style="color:#4d8eff; font-size:0.82rem; text-decoration:none; margin-left:0.35rem;">Justification</a>'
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
                <input name="created_by" placeholder="Requested by" required>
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

@app.post("/exceptions")
def exceptions_create(
    request: Request,
    finding_id: str = Form(""),
    cve_id: str = Form(""),
    rationale: str = Form(...),
    compensating_controls: str = Form(""),
    risk_owner: str = Form(""),
    created_by: str = Form(...),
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
        created_by=created_by
    )
    db.add(ex)
    db.commit()
    return RedirectResponse("/exceptions?msg=" + quote("Exception request submitted"), status_code=303)


@app.post("/exceptions/{ex_id}/approve")
def exceptions_approve(request: Request, ex_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    ex = db.query(ExceptionRequest).filter(ExceptionRequest.id == ex_id).first()
    if ex:
        ex.status = "Approved"
        ex.approved_by = require_auth(request)
        ex.approved_at = datetime.utcnow()
        if not ex.expiration_date:
            ex.expiration_date = datetime.utcnow() + timedelta(days=90)
        db.commit()
    return RedirectResponse("/exceptions?msg=" + quote("Exception approved"), status_code=303)

@app.post("/exceptions/{ex_id}/deny")
def exceptions_deny(request: Request, ex_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    ex = db.query(ExceptionRequest).filter(ExceptionRequest.id == ex_id).first()
    if ex:
        ex.status = "Rejected"
        ex.approved_by = require_auth(request)
        ex.approved_at = datetime.utcnow()
        db.commit()
    return RedirectResponse("/exceptions?msg=" + quote("Exception denied"), status_code=303)

# ---------------------------------------------------------------------------
# Weekly Scorecard
# ---------------------------------------------------------------------------
from app.services.scorecard import weekly_scorecard
from app.services.ai import get_ai_provider
from app.services.ai.factory import save_ai_config
from app.services.vendor_templates import list_templates, get_template
import csv
from io import StringIO, BytesIO
from fastapi.responses import StreamingResponse
import pandas as pd


@app.get("/exceptions/delete/{exception_id}")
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


@app.post("/assets/delete-selected")
def delete_selected_assets(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Asset).filter(Asset.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assets?msg=Selected+assets+deleted", status_code=303)

@app.post("/evidence/delete-selected")
def delete_selected_evidence(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Evidence).filter(Evidence.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/evidence?msg=Selected+evidence+deleted", status_code=303)

@app.post("/assessments/delete-selected")
def delete_selected_assessments(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Assessment).filter(Assessment.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assessments?msg=Selected+assessments+deleted", status_code=303)

@app.post("/exceptions/delete-selected")
def delete_selected_exceptions(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(ExceptionRequest).filter(ExceptionRequest.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/exceptions?msg=Selected+exceptions+deleted", status_code=303)

@app.get("/scorecard", response_class=HTMLResponse)
def scorecard_page(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    data = weekly_scorecard(db)
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Weekly Scorecard · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            * {{ box-sizing:border-box; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            .brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
            .container {{ max-width:900px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
            .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin-bottom:1rem; }}
            .metric {{ font-size:2.2rem; font-weight:650; color:var(--accent); }}
            .label {{ color:var(--muted); font-size:0.9rem; margin-top:0.25rem; }}
            .export {{ margin-top:1.5rem; }}
            .export {{ display:flex; flex-wrap:wrap; gap:0.5rem; margin-top:1.75rem; }}
            .export a {{ display:inline-flex; align-items:center; padding:0.45rem 0.9rem; background:var(--accent); color:#fff; text-decoration:none; border-radius:6px; font-size:0.8rem; font-weight:600; white-space:nowrap; }}
            .export a:hover {{ opacity:0.92; }}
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
            <h1>Weekly Scorecard</h1>
            <p class="label">Generated {data['generated']}</p>
            <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:1rem;">
                <div class="card"><div class="metric">{data['open_findings']}</div><div class="label">Open Findings</div></div>
                <div class="card"><div class="metric">{data['overdue']}</div><div class="label">Overdue</div></div>
                <div class="card"><div class="metric">{data['critical_high']}</div><div class="label">Critical / High</div></div>
                <div class="card"><div class="metric">{data['verified_closed']}</div><div class="label">Verified Closed</div></div>
                <div class="card"><div class="metric">{data['pending_exceptions']}</div><div class="label">Pending Exceptions</div></div>
                <div class="card"><div class="metric">{data['approved_exceptions']}</div><div class="label">Approved Exceptions</div></div>
                <div class="card"><div class="metric">{data['assessments_this_week']}</div><div class="label">Assessments (7d)</div></div>
            </div>
            <div class="export">
                <form method="get" action="/export/scorecard" style="display:flex; gap:0.5rem; align-items:center;">
                    <select name="format" style="padding:0.45rem 0.75rem; border-radius:6px; background:var(--surface); color:var(--text); border:1px solid var(--border);">
                        <option value="findings-csv">Findings (CSV)</option>
                        <option value="findings-xlsx">Findings (XLSX)</option>
                        <option value="findings-json">Findings (JSON)</option>
                        <option value="exceptions-csv">Exceptions (CSV)</option>
                        <option value="exceptions-xlsx">Exceptions (XLSX)</option>
                        <option value="exceptions-json">Exceptions (JSON)</option>
                        <option value="scorecard-pdf">Scorecard (PDF)</option>
                        <option value="scorecard-json">Scorecard (JSON)</option>
                        <option value="scorecard-csv">Scorecard Metrics (CSV)</option>
                    </select>
                    <button type="submit" style="padding:0.45rem 1rem; background:var(--accent); color:#fff; border:none; border-radius:6px; font-weight:600; cursor:pointer;">Export</button>
                </form>
            </div>
        </div>
    </body>
    </html>
    """








@app.get("/settings", response_class=HTMLResponse)
def settings_hub(request: Request, msg: str = Query(None), error: str = Query(None)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    flash = ""
    if msg:
        flash = f'<p style="background:rgba(46,160,67,0.12); border:1px solid rgba(46,160,67,0.4); color:#7ee787; padding:0.75rem; border-radius:8px;">{msg.replace("+", " ")}</p>'
    if error:
        flash = f'<p style="background:rgba(215,58,73,0.12); border:1px solid rgba(215,58,73,0.4); color:#ff7b72; padding:0.75rem; border-radius:8px;">{error.replace("+", " ")}</p>'
    return f"""
    <!DOCTYPE html>
    <html><head><title>Settings</title>
    <link rel="stylesheet" href="/static/aegis-theme.css">
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:600px; }}
        a {{ display:block; margin:0.75rem 0; color:#4d8eff; text-decoration:none; font-size:1.05rem; }}
        a:hover {{ text-decoration:underline; }}
    </style></head>
    <body>
        <div class="card">
            {flash}<h2>Settings</h2>
            <a href="/settings/ai">AI Provider Settings</a>
            <a href="/settings/sla">Remediation Deadlines</a>
            <a href="/settings/backup">Backup</a>
            <a href="/settings/password">Change Password</a>
            <a href="/settings/reset" style="color:#ff7b72;">Factory Reset</a>
            <a href="/">Back to Dashboard</a>
        </div>
    </body></html>
    """

@app.get("/settings/password", response_class=HTMLResponse)
def change_password_form(request: Request, error: str = Query("")):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from html import escape
    flash = f'<p style="color:#ff7b72">{escape(error)}</p>' if error else ""
    return """
    <!DOCTYPE html>
    <html><head><title>Change Password</title>
    <link rel="stylesheet" href="/static/aegis-theme.css">
    <style>
        body { font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }
        .card { background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.75rem; max-width:480px; margin:2rem auto; }
        label { display:block; margin:0.9rem 0 0.3rem; color:#9aa3b5; font-size:0.95rem; }
        input { width:100%; padding:0.7rem 0.9rem; border-radius:8px; background:#111; color:#e8eaed; border:1px solid #2d3444; }
        button { margin-top:1.25rem; padding:0.7rem 1.4rem; background:#4d8eff; color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }
        button:hover { background:#3a7aed; }
    </style></head>
    <body>
        <div class="card">
            <h2>Change Password</h2>
            <!--flash-->
            <form method="post" action="/settings/password" style="max-width:420px;">
                <label>Current Password</label>
                <input type="password" name="current" required>
                <label>New Password</label>
                
            <p style="font-size:0.8rem;color:var(--muted);margin-top:-0.5rem;">Use at least 12 characters with a mix of letters, numbers, and symbols.</p>
            <input type="password" name="new_password" required minlength="12">
                <label>Confirm New Password</label>
                <input type="password" name="confirm" required minlength="12">
                <button type="submit">Update Password</button>
            </form>
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a></p>
        </div>
    </body></html>
    """.replace("<!--flash-->", flash)

@app.post("/settings/password")
def change_password(request: Request, current: str = Form(...), new_password: str = Form(...), confirm: str = Form(...), db: Session = Depends(get_db)):
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    try:
        user_info = require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if new_password != confirm:
        return RedirectResponse("/settings/password?error=Passwords+do+not+match", status_code=303)
    if len(new_password) < 12:
        return RedirectResponse("/settings/password?error=Password+must+be+at+least+12+characters", status_code=303)
    username = user_info if isinstance(user_info, str) else user_info.get("username")
    user = db.query(User).filter(User.username == username).first()
    if not user or not pwd_context.verify(current, user.hashed_password):
        return RedirectResponse("/settings/password?error=Current+password+incorrect", status_code=303)
    user.hashed_password = pwd_context.hash(new_password)
    db.commit()
    print(f"Password updated for user: {username}")
    return RedirectResponse("/settings?msg=Password+updated+successfully", status_code=303)


# ---- User management (admin only) ----
def _admin_user(request: Request, db: Session):
    username = sessions.get(request.cookies.get("session"))
    user = db.query(User).filter(User.username == username).first() if username else None
    return user if user and user.role == "admin" else None

def _users_back(message: str):
    return RedirectResponse("/users?msg=" + quote(message), status_code=303)

def _hash_password(password: str):
    from passlib.context import CryptContext
    return CryptContext(schemes=["bcrypt"]).hash(password)

def _password_ok(password: str):
    return len(password) >= 12 and len(password.encode()) <= 72

@app.get("/users", response_class=HTMLResponse)
def users_page(request: Request, msg: str = Query(""), db: Session = Depends(get_db)):
    from html import escape
    if request.cookies.get("session") not in sessions:
        return RedirectResponse("/login")
    me = _admin_user(request, db)
    if not me:
        return HTMLResponse("Admins only.", status_code=403)
    users = db.query(User).order_by(User.username).all()
    rows = ""
    for u in users:
        uid = f'<input type="hidden" name="user_id" value="{u.id}">'
        if u.id == me.id:
            actions = '<a class="btn btn-secondary" href="/settings/password">Change password</a>'
        else:
            other = "analyst" if u.role == "admin" else "admin"
            flag, label = ("0", "Enable") if u.disabled else ("1", "Disable")
            actions = f"""<details class="manage" name="manage"><summary class="btn btn-secondary">Manage</summary>
<div class="panel">
<form method="post" action="/users/role">{uid}<input type="hidden" name="role" value="{other}">
<button class="btn btn-secondary">Make {other}</button></form>
<form method="post" action="/users/password">{uid}
<input type="password" name="password" placeholder="New password (12+)" minlength="12" required>
<button class="btn btn-primary">Reset password</button></form>
<form method="post" action="/users/disable">{uid}<input type="hidden" name="disabled" value="{flag}">
<button class="btn btn-secondary">{label} account</button></form>
<form method="post" action="/users/delete" data-name="{escape(u.username)}"
 onsubmit="return confirm('Permanently delete ' + this.dataset.name + '? This cannot be undone.')">{uid}
<button class="btn btn-danger">Delete account</button></form>
</div></details>"""
        you = ' <span class="badge badge-epss">You</span>' if u.id == me.id else ""
        role_class = "badge-epss" if u.role == "admin" else "badge-grey"
        state, state_class = ("Disabled", "badge-critical") if u.disabled else ("Active", "badge-low")
        detail = " &middot; ".join(escape(x) for x in (u.username, u.email) if x)
        rows += f"""<tr><td><strong>{escape(u.full_name or u.username)}</strong>{you}<div class="text-muted text-sm">{detail}</div></td>
<td><span class="badge {role_class}">{escape(u.role.title())}</span></td>
<td><span class="badge {state_class}">{state}</span></td>
<td class="actions">{actions}</td></tr>"""
    cards = "".join(
        f'<div class="kpi-card"><div class="kpi-label">{name}</div><div class="kpi-value">{value}</div></div>'
        for name, value in (
            ("Total users", len(users)),
            ("Active", sum(not u.disabled for u in users)),
            ("Admins", sum(u.role == "admin" for u in users)),
            ("Disabled", sum(bool(u.disabled) for u in users))))
    flash = f'<div class="flash note">{escape(msg)}</div>' if msg else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Users &middot; Wardline Aegis VRX</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>
header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:1rem;
  background:var(--bg-elevated); border-bottom:1px solid var(--border); padding:.85rem 2rem; }}
.brand h1 {{ margin:0; font-size:1.15rem; }}
.container {{ max-width:1100px; }}
.kpi-grid {{ grid-template-columns:repeat(auto-fit, minmax(160px, 1fr)); }}
.card {{ margin-bottom:24px; }}
.add-grid {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:14px; align-items:end; }}
.add-grid .btn {{ justify-content:center; height:42px; }}
.note {{ background:var(--accent-soft); border:1px solid var(--accent); }}
.badge-grey {{ background:rgba(139,147,167,.15); color:#c9d1e0; }}
.actions {{ text-align:right; width:240px; }}
.manage summary {{ list-style:none; }}
.manage summary::-webkit-details-marker {{ display:none; }}
.manage .panel {{ margin-top:10px; padding:12px; background:var(--bg-elevated); border:1px solid var(--border);
  border-radius:var(--radius); display:flex; flex-direction:column; gap:10px; text-align:left; }}
.manage form {{ display:flex; flex-direction:column; gap:6px; margin:0; }}
.manage .btn {{ justify-content:center; }}
</style></head>
<body>
<div class="container">
<h2 class="page-title">User Management</h2>
<p class="page-subtitle">Add people, set their role and control access.</p>
{flash}
<div class="kpi-grid">{cards}</div>
<div class="card"><div class="card-header"><h3 class="card-title">Add user</h3></div>
<form method="post" action="/users/add" class="add-grid">
<div><label>Username</label><input type="text" name="username" required></div>
<div><label>Full name</label><input type="text" name="full_name"></div>
<div><label>Email</label><input type="email" name="email"></div>
<div><label>Password (12+ characters)</label><input type="password" name="password" minlength="12" required></div>
<div><label>Role</label><select name="role"><option value="analyst">Analyst</option><option value="admin">Admin</option></select></div>
<button class="btn btn-primary">Add user</button>
</form></div>
<table><tr><th>User</th><th>Role</th><th>Status</th><th class="actions">Actions</th></tr>{rows}</table>
</div>
</body></html>"""

@app.post("/users/delete")
def users_delete(request: Request, user_id: int = Form(...), db: Session = Depends(get_db)):
    me = _admin_user(request, db)
    if not me:
        return HTMLResponse("Admins only.", status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.id == me.id:
        return _users_back("That change is not allowed.")
    name = user.username
    db.delete(user)
    db.commit()
    for sid, who in list(sessions.items()):
        if who == name:
            del sessions[sid]
    return _users_back(f"Account {name} deleted.")

@app.post("/users/add")
def users_add(request: Request, username: str = Form(...), password: str = Form(...), role: str = Form(...),
              full_name: str = Form(""), email: str = Form(""), db: Session = Depends(get_db)):
    if not _admin_user(request, db):
        return HTMLResponse("Admins only.", status_code=403)
    username, email = username.strip(), email.strip() or None
    if not username or role not in ("admin", "analyst") or not _password_ok(password):
        return _users_back("Check the username, role and password (12 to 72 characters).")
    if db.query(User).filter(User.username == username).first():
        return _users_back("That username already exists.")
    if email and db.query(User).filter(User.email == email).first():
        return _users_back("That email is already used.")
    db.add(User(username=username, email=email, full_name=full_name.strip(),
                role=role, hashed_password=_hash_password(password)))
    db.commit()
    return _users_back("User added.")

@app.post("/users/role")
def users_role(request: Request, user_id: int = Form(...), role: str = Form(...), db: Session = Depends(get_db)):
    me = _admin_user(request, db)
    if not me:
        return HTMLResponse("Admins only.", status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.id == me.id or role not in ("admin", "analyst"):
        return _users_back("That change is not allowed.")
    user.role = role
    db.commit()
    return _users_back("Role updated.")

@app.post("/users/disable")
def users_disable(request: Request, user_id: int = Form(...), disabled: int = Form(...), db: Session = Depends(get_db)):
    me = _admin_user(request, db)
    if not me:
        return HTMLResponse("Admins only.", status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.id == me.id:
        return _users_back("That change is not allowed.")
    user.disabled = bool(disabled)
    db.commit()
    if user.disabled:
        for sid, name in list(sessions.items()):
            if name == user.username:
                del sessions[sid]
        return _users_back("Account disabled and user logged out.")
    return _users_back("Account enabled.")

@app.post("/users/password")
def users_password(request: Request, user_id: int = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    me = _admin_user(request, db)
    if not me:
        return HTMLResponse("Admins only.", status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.id == me.id or not _password_ok(password):
        return _users_back("Password not changed. Use 12 to 72 characters.")
    user.hashed_password = _hash_password(password)
    db.commit()
    for sid, name in list(sessions.items()):
        if name == user.username:
            del sessions[sid]
    return _users_back("Password reset and user logged out.")

@app.get("/settings/reset", response_class=HTMLResponse)
def factory_reset_form(request: Request, error: str = Query("")):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from html import escape
    note = f'<p class="warning">{escape(error)}</p>' if error else ""
    return """
    <!DOCTYPE html>
    <html><head><title>Factory Reset</title>
    <link rel="stylesheet" href="/static/aegis-theme.css">
    <style>
        body { font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }
        .card { background:#1a1f2a; border:1px solid #d73a49; border-radius:10px; padding:1.75rem; max-width:560px; margin:2rem auto; }
        .warning { color:#ff7b72; font-weight:600; }
        button { margin-top:1rem; padding:0.7rem 1.4rem; background:#d73a49; color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }
    </style></head>
    <body>
        <div class="card">
            <h2 class="warning">Factory Reset</h2>
            <p class="warning">This will permanently delete all data and restore the system to a clean default state.</p>
            <p>This action cannot be undone. All CVEs, assets, findings, evidence, assessments, and exceptions will be removed.</p>
            <form method="post" action="/settings/reset" onsubmit="return confirm('FINAL WARNING: This will delete ALL data. Are you absolutely sure?');">
                <label>Your password<br><input type="password" name="password" required></label><br>
                <button type="submit">Confirm Factory Reset</button>
            </form>
            <p><a href="/settings/backup" style="color:#4d8eff;"><b>Download a backup first</b></a></p>
            <p style="margin-top:1.5rem;"><a href="/settings" style="color:#4d8eff;">Cancel and return to Settings</a></p>
            <!--note-->
        </div>
    </body></html>
    """.replace("<!--note-->", note)

@app.post("/settings/reset")
def factory_reset(request: Request, password: str = Form(""), db: Session = Depends(get_db)):
    try:
        user_info = require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    username = user_info if isinstance(user_info, str) else user_info.get("username")
    user = db.query(User).filter(User.username == username).first()
    if not user or user.role != "admin":
        return RedirectResponse("/settings?error=Only+administrators+can+perform+a+factory+reset", status_code=303)
    from passlib.context import CryptContext
    key = (username.lower(), "factory-reset")
    if locked(key):
        return RedirectResponse("/settings/reset?error=" + quote("Too many failed attempts. Wait 15 minutes."), status_code=303)
    if not CryptContext(schemes=["bcrypt"], deprecated="auto").verify(password, user.hashed_password):
        failed(key)
        return RedirectResponse("/settings/reset?error=" + quote("Password incorrect. Nothing was deleted."), status_code=303)
    cleared(key)
    # Drop and recreate all tables
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    # Re-seed admin
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    db.add(User(
        username="admin",
        email="admin@wardline.local",
        hashed_password=pwd_context.hash("change-me-now"),
        full_name="Administrator",
        role="admin"
    ))
    db.commit()
    sessions.clear()
    return RedirectResponse("/login?msg=System+reset+to+defaults.+Login+with+admin+/+change-me-now", status_code=303)

@app.get("/settings/sla", response_class=HTMLResponse)
def sla_form(request: Request, msg: str = Query(""), db: Session = Depends(get_db)):
    from html import escape
    from app.services.prioritization import SEVERITIES, load_sla
    if not _admin_user(request, db):
        return HTMLResponse("Admins only.", status_code=403)
    sla = load_sla()
    rows = "".join(
        f'<tr><td>{s}</td>'
        f'<td><input type="number" name="{s}_normal" value="{sla[s]["normal"]}" min="1" max="365" required></td>'
        f'<td><input type="number" name="{s}_kev" value="{sla[s]["kev"]}" min="1" max="365" required></td></tr>'
        for s in SEVERITIES)
    return f"""<!DOCTYPE html>
<html><head><title>Remediation Deadlines</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>
body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
.card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.75rem; max-width:560px; margin:2rem auto; }}
td, th {{ padding:.6rem; border-bottom:1px solid #2d3444; text-align:left; }}
input {{ width:7rem; padding:.5rem; background:#111; color:#e8eaed; border:1px solid #2d3444; border-radius:6px; }}
button {{ margin-top:1.25rem; padding:.7rem 1.4rem; background:#4d8eff; color:#fff; border:none; border-radius:8px; cursor:pointer; }}
a {{ color:#4d8eff; }}
</style></head><body><div class="card">
<h2>Remediation Deadlines (days)</h2>
<p>{escape(msg)}</p>
<p>KEV+ means the vulnerability is in CISA's Known Exploited Vulnerabilities catalog. Saving also updates the due dates of findings that are not yet verified closed.</p>
<form method="post" action="/settings/sla">
<table><tr><th>Severity</th><th>KEV-</th><th>KEV+</th></tr>{rows}</table>
<button>Save and update due dates</button>
</form>
<p><a href="/settings">Back to Settings</a></p>
</div></body></html>"""

@app.post("/settings/sla")
async def sla_save(request: Request, db: Session = Depends(get_db)):
    from datetime import datetime
    from app.services.prioritization import SEVERITIES, save_sla
    if not _admin_user(request, db):
        return HTMLResponse("Admins only.", status_code=403)
    form = await request.form()
    try:
        sla = {s: {k: int(form[f"{s}_{k}"]) for k in ("normal", "kev")} for s in SEVERITIES}
        valid = all(1 <= d["kev"] <= d["normal"] <= 365 for d in sla.values())
    except (KeyError, ValueError):
        valid = False
    if not valid:
        return RedirectResponse("/settings/sla?msg=" + quote("Not saved. Use 1 to 365 days, with KEV+ no longer than KEV-."), status_code=303)
    save_sla(sla)
    kev_ids = {c.cve_id for c in db.query(CVE).filter(CVE.kev == True).all()}
    count = 0
    for f in db.query(Finding).all():
        if f.status == "Verified Closed":
            continue
        f.is_kev = f.cve_id in kev_ids
        f.due_date = None
        f.discovered_at = f.discovered_at or datetime.utcnow()
        info = calculate_priority(f)
        f.due_date, f.sla_days, f.priority = info["sla_due"], info["sla_days"], info["kev_label"]
        count += 1
    db.commit()
    return RedirectResponse("/settings/sla?msg=" + quote(f"Saved. {count} finding(s) updated."), status_code=303)

@app.get("/settings/ai", response_class=HTMLResponse)
def ai_settings(request: Request, db: Session = Depends(get_db)):
    if request.cookies.get("session") not in sessions:
        return RedirectResponse("/login")
    if not _admin_user(request, db):
        return HTMLResponse("Admins only.", status_code=403)
    current = get_ai_provider()
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Settings</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:640px; }}
        label {{ display:block; margin:0.75rem 0 0.25rem; color:#9aa3b5; }}
        input, select {{ width:100%; padding:0.55rem; border-radius:6px; background:#111; color:#e8eaed; border:1px solid #2d3444; }}
        button {{ margin-top:1rem; padding:0.6rem 1.2rem; background:#4d8eff; color:#fff; border:none; border-radius:6px; font-weight:600; }}
        .note {{ font-size:0.85rem; color:#9aa3b5; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>AI Provider Settings</h2>
            <p>Current provider: <strong>{current.name()}</strong> — Available: {"Yes" if current.is_available() else "No"}</p>
            <form method="post" action="/settings/ai">
                <label>Provider</label>
                <select name="provider">
                    <option value="ollama">Ollama (local)</option>
                    <option value="openai">OpenAI / OpenAI-compatible</option>
                    <option value="grok">Grok (xAI)</option>
                    <option value="openrouter">OpenRouter</option>
                </select>
                <label>Base URL</label>
                <input name="base_url" placeholder="http://localhost:11434 or https://api.openai.com/v1">
                <label>Model name</label>
                <input name="model" placeholder="llama3.1 or gpt-4o-mini">
                <label>API Key (leave blank for Ollama)</label>
                <input name="api_key" type="password" placeholder="sk-...">
                <button type="submit">Save & Test</button>
            </form>
            <p class="note">Settings are stored in environment variables for this session. Restart the server after saving if you change providers.</p>
            <p><a href="/ai/test" style="color:#4d8eff;">Run AI Test</a> · <a href="/" style="color:#4d8eff;">Dashboard</a></p>
        </div>
    </body></html>
    """

@app.post("/settings/ai")
def ai_settings_save(request: Request, provider: str = Form(...), base_url: str = Form(""), model: str = Form(""),
                     api_key: str = Form(""), db: Session = Depends(get_db)):
    if request.cookies.get("session") not in sessions:
        return RedirectResponse("/login", status_code=303)
    if not _admin_user(request, db):
        return HTMLResponse("Admins only.", status_code=403)
    from urllib.parse import urlsplit
    from app.services.ai.factory import _load_config
    base_url, model, api_key = base_url.strip(), model.strip(), api_key.strip()
    url = urlsplit(base_url)
    local = url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")
    if base_url and url.scheme != "https" and not local:
        return HTMLResponse("Not saved: the address must start with https:// (http is allowed for this computer only).", status_code=400)
    old = _load_config()
    if not api_key and base_url == old.get("base_url"):
        api_key = old.get("api_key", "")  # blank keeps the key, but only for the same address
    save_ai_config(provider, base_url, model, api_key)
    return RedirectResponse("/settings/ai?msg=Saved", status_code=303)




@app.get("/timescope", response_class=HTMLResponse)
def timescope_page(request: Request, start: str = Query(""), end: str = Query(""), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from datetime import datetime
    q_a = db.query(Assessment)
    q_f = db.query(Finding)
    if start:
        try:
            start_dt = datetime.fromisoformat(start)
            q_a = q_a.filter(Assessment.created_at >= start_dt)
            q_f = q_f.filter(Finding.discovered_at >= start_dt)
        except Exception:
            pass
    if end:
        try:
            end_dt = datetime.fromisoformat(end)
            q_a = q_a.filter(Assessment.created_at <= end_dt)
            q_f = q_f.filter(Finding.discovered_at <= end_dt)
        except Exception:
            pass
    assessments = q_a.order_by(Assessment.created_at.desc()).limit(50).all()
    findings = q_f.order_by(Finding.discovered_at.desc()).limit(50).all()
    a_rows = "".join(
        f'<tr><td>{a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "-"}</td>'
        f'<td><a href="/ai/exploitability/{a.cve_id}" style="color:var(--accent);">{a.cve_id}</a></td>'
        f'<td>{a.risk_rating or "-"}</td><td>{a.decision or "-"}</td><td>{(a.recommendation or "")[:80]}</td></tr>'
        for a in assessments
    ) or "<tr><td colspan='5' class='muted' style='text-align:center;padding:1.5rem;'>No assessments in this date range.</td></tr>"
    f_rows = "".join(
        f'<tr><td>{f.discovered_at.strftime("%Y-%m-%d") if f.discovered_at else "-"}</td>'
        f'<td><a href="/ai/exploitability/{f.cve_id}" style="color:var(--accent);">{f.cve_id}</a></td>'
        f'<td>{f.severity or "-"}</td><td>{f.status or "-"}</td><td>{f.owner or "-"}</td></tr>'
        for f in findings
    ) or "<tr><td colspan='5' class='muted' style='text-align:center;padding:1.5rem;'>No findings in this date range.</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>TimeScope · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; }}
            .container {{ max-width:1100px; margin:0 auto; padding:2rem 1.5rem; }}
            table {{ border-collapse:collapse; width:100%; margin-top:0.5rem; font-size:0.9rem; }}
            th,td {{ border:1px solid var(--border); padding:0.6rem 0.8rem; }}
            th {{ background:var(--surface); color:var(--muted); font-size:0.8rem; }}
            .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.25rem; margin-bottom:1.5rem; }}
        </style>
    </head>
    <body>
        <header>
    <link rel="stylesheet" href="/static/aegis-theme.css">
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/" class="{nav_active("/", request.url.path)}">Dashboard</a>
                <a href="/cves" class="{nav_active("/cves", request.url.path)}">CVEs</a>
                <a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/scoreboard/auto">Auto Scoreboard</a>
                <a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
                <a href="/logout">Logout</a>
            </nav>
        </header>
        <div class="container">
            <h1>TimeScope — Historical View</h1>
            <form method="get" action="/timescope" style="margin-bottom:1.5rem; display:flex; gap:0.75rem; align-items:end;">
                <div><label>Start (YYYY-MM-DD)</label><input name="start" value="{start}" placeholder="2026-12-01"></div>
                <div><label>End (YYYY-MM-DD)</label><input name="end" value="{end}" placeholder="2026-12-31"></div>
                <button type="submit">Filter</button>
                <a href="/timescope" style="color:var(--muted); margin-left:0.5rem;">Clear</a>
            </form>
            <div class="card">
                <h3>Recent Assessments</h3>
                <table>
                    <tr><th>When</th><th>CVE</th><th>Risk</th><th>Decision</th><th>Recommendation</th></tr>
                    {a_rows}
                </table>
            </div>
            <div class="card">
                <h3>Recent Findings</h3>
                <table>
                    <tr><th>Discovered</th><th>CVE</th><th>Severity</th><th>Status</th><th>Owner</th></tr>
                    {f_rows}
                </table>
            </div>
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a></p>
        </div>
    </body>
    </html>
    """

@app.get("/scoreboard/auto", response_class=HTMLResponse)
def auto_scoreboard(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    data = weekly_scorecard(db)
    provider = get_ai_provider()
    kev_text = "\n".join([f"- {k['cve']}: {k['name']} (added {k['date']})" for k in data.get("kev_newest", [])]) or "None"
    prompt = f"""Generate a concise executive scorecard summary using these metrics:
Open Findings: {data['open_findings']}
Overdue: {data['overdue']}
Critical/High: {data['critical_high']}
Verified Closed: {data['verified_closed']}
Pending Exceptions: {data['pending_exceptions']}
Approved Exceptions: {data['approved_exceptions']}
Assessments (7d): {data['assessments_this_week']}
SLA Attainment: {data['sla_attainment']}%
Newest CISA KEV entries:
{kev_text}
Generated: {data['generated']}

Write 4-6 short bullet points suitable for a leadership email or dashboard card."""
    summary = provider.generate(prompt, system="You are a cybersecurity executive assistant. Be concise and professional.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>Automated Scoreboard</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .metric {{ display:inline-block; margin:0.5rem 1rem 0.5rem 0; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>Automated Weekly Scoreboard</h2>
            <p>Generated {data['generated']}</p>
            <div>
                <span class="metric"><strong>{data['open_findings']}</strong> Open</span>
                <span class="metric"><strong>{data['overdue']}</strong> Overdue</span>
                <span class="metric"><strong>{data['critical_high']}</strong> Critical/High</span>
                <span class="metric"><strong>{data['verified_closed']}</strong> Verified</span>
                <span class="metric"><strong>{data['sla_attainment']}%</strong> SLA Attainment</span>
            </div>
            <h3>Newest CISA KEV</h3>
            <ul>
                {"".join([f'<li><a href="https://nvd.nist.gov/vuln/detail/{k["cve"]}" target="_blank" style="color:#4d8eff;">{k["cve"]}</a> — {k["name"]} ({k["date"]})</li>' for k in data.get("kev_newest", [])]) or "<li>None available</li>"}
            </ul>
            <h3>AI Executive Summary</h3>
            <div class="result">{summary}</div>
            <p><a href="/scorecard" style="color:#4d8eff;">Full Scorecard</a> · <a href="/" style="color:#4d8eff;">Dashboard</a></p>
        </div>
    </body></html>
    """



@app.get("/ai/writeup/{finding_id}", response_class=HTMLResponse)
def ai_writeup(request: Request, finding_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        return HTMLResponse("<h2>Finding not found</h2><a href='/findings'>Back</a>")
    provider = get_ai_provider()
    prompt = f"""Write a concise technical risk justification for the following finding:
CVE: {f.cve_id}
Severity: {f.severity or 'Unknown'}
Priority: {getattr(f, 'priority_info', {}).get('priority_score', 'N/A') if hasattr(f, 'priority_info') else 'N/A'}
Status: {f.status or 'Open'}
Owner: {f.owner or 'Unassigned'}
Due: {f.due_date.strftime('%Y-%m-%d') if f.due_date else 'None'}
Asset: {f.asset.hostname if f.asset else 'None'}
Notes: {f.notes or 'None'}

Provide:
1. Risk summary (2-3 sentences)
2. Recommended action and timeline
3. Compensating controls (if any)
Keep it professional and suitable for a ticket or leadership brief."""
    result = provider.generate(prompt, system="You are a senior vulnerability management analyst. Be concise and factual.")
    return f"""
    <!DOCTYPE html>
    <html><head><title>AI Write-up</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>AI Risk Justification — {f.cve_id}</h2>
            <div class="result">{result or "No response from the AI provider. Check AI Settings and try again."}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <p><a href="/findings" style="color:#4d8eff;">Back to Findings</a></p>
        </div>
    </body></html>
    """

@app.get("/ai/exploitability/{cve_id}", response_class=HTMLResponse)
def ai_exploitability(request: Request, cve_id: str, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve = db.query(CVE).filter(CVE.cve_id == cve_id.upper()).first()
    if not cve:
        return HTMLResponse("<h2>CVE not found</h2><a href='/cves'>Back</a>")
    provider = get_ai_provider()
    prompt = f"""Assess the realistic exploitability of {cve.cve_id}.
Description: {cve.description or 'No description available'}
CVSS: {cve.cvss_score or 'Unknown'}
Severity: {cve.severity or 'Unknown'}
KEV: {'Yes' if cve.kev else 'No'}
EPSS: {cve.epss or 'Unknown'}

Provide:
1. Realistic exploitability rating (Likely / Possible / Unlikely)
2. 2-3 sentence justification
3. Recommended immediate action
Keep the response concise and professional."""
    result = provider.generate(prompt, system="You are a senior vulnerability researcher. Be factual and concise.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>Exploitability Assessment</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>AI Exploitability Assessment — {cve.cve_id}</h2>
            <p>CVSS: {cve.cvss_score or '-'} · Severity: {cve.severity or '-'} · KEV: {'Yes' if cve.kev else 'No'} · EPSS: {cve.epss or '-'}</p>
            <div class="result">{result or "No response from the AI provider. Check AI Settings and try again."}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <p><a href="/cves" style="color:#4d8eff;">Back to CVEs</a> · <a href="/findings" style="color:#4d8eff;">Findings</a></p>
        </div>
    </body></html>
    """

@app.get("/ai/builder", response_class=HTMLResponse)
def ai_builder(request: Request):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    return """
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Dashboard Builder</title>
    <style>
        body { font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }
        .card { background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }
        textarea { width:100%; padding:0.6rem; border-radius:6px; background:#111; color:#e8eaed; border:1px solid #2d3444; }
        button { margin-top:0.75rem; padding:0.6rem 1.2rem; background:#4d8eff; color:#fff; border:none; border-radius:6px; font-weight:600; }
        .result { margin-top:1.5rem; background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; }
    </style></head>
    <body>
        <div class="card">
            <h2>AI Dashboard & Executive Document Builder</h2>
            <p style="color:#9aa3b5;">Describe the dashboard or executive document you need. The configured AI provider will generate it.</p>
            <form method="post" action="/ai/builder">
                <textarea name="prompt" rows="5" placeholder="Example: Create a one-page executive summary of open Critical and High findings, including overdue items and recommended actions."></textarea>
                <button type="submit">Generate</button>
            </form>
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a> · <a href="/settings/ai" style="color:#4d8eff;">AI Settings</a></p>
        </div>
    </body></html>
    """

@app.post("/ai/builder", response_class=HTMLResponse)
def ai_builder_generate(request: Request, prompt: str = Form(...)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not prompt.strip():
        return RedirectResponse("/ai/builder?error=Prompt+required", status_code=303)
    provider = get_ai_provider()
    system = "You are a senior cybersecurity executive assistant for Wardline Aegis VRX. Produce clear, professional, concise output suitable for C-suite or leadership meetings. Use plain text or simple markdown."
    result = provider.generate(prompt, system=system)
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Result</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
        button {{ padding:0.5rem 1rem; background:#4d8eff; color:#fff; border:none; border-radius:6px; }}
    </style></head>
    <body>
        <div class="card">
            <h2>Generated Document</h2>
            <div class="result">{result or "No response from the AI provider. Check AI Settings and try again."}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <form method="post" action="/ai/builder/download">
                <input type="hidden" name="content" value="{result.replace('"', '&quot;')}">
                <button type="submit">Download as .txt</button>
            </form>
            <p><a href="/ai/builder" style="color:#4d8eff;">Generate another</a> · <a href="/" style="color:#4d8eff;">Dashboard</a></p>
        </div>
    </body></html>
    """

@app.post("/ai/builder/download")
def ai_builder_download(content: str = Form(...)):
    from fastapi.responses import Response
    return Response(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": "attachment; filename=executive_document.txt"}
    )

@app.get("/ai/test", response_class=HTMLResponse)
def ai_test(request: Request):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    provider = get_ai_provider()
    available = provider.is_available()
    sample = ""
    if available:
        sample = provider.generate("Reply with exactly: Wardline Aegis VRX AI is online.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Test</title>
    <style>body{{font-family:system-ui;background:#0f1218;color:#e8eaed;padding:2rem;}}
    .card{{background:#1a1f2a;border:1px solid #2d3444;border-radius:10px;padding:1.5rem;max-width:700px;}}
    pre{{white-space:pre-wrap;background:#111;padding:1rem;border-radius:6px;}}</style></head>
    <body>
        <div class="card">
            <h2>AI Provider Test</h2>
            <p><strong>Provider:</strong> {provider.name()}</p>
            <p><strong>Available:</strong> {"Yes" if available else "No"}</p>
            <h3>Sample response</h3>
            <pre>{sample or "Provider not reachable. Check AI Settings and try again."}</pre>
            {"<p style='color:#ff7b72;'>Error: the provider returned an error. Verify the model name, API key, and base URL in AI Settings.</p>" if sample and sample.startswith("[") else ""}
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a></p>
        </div>
    </body></html>
    """

@app.get("/import", response_class=HTMLResponse)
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

@app.post("/import/upload")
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

@app.get("/export/scorecard")
def export_scorecard_handler(request: Request, format: str = "scorecard-pdf", db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if format == "findings-csv":
        return RedirectResponse("/export/findings.csv")
    if format == "findings-xlsx":
        return RedirectResponse("/export/findings.xlsx")
    if format == "findings-json":
        return RedirectResponse("/export/findings.json")
    if format == "exceptions-csv":
        return RedirectResponse("/export/exceptions.csv")
    if format == "exceptions-xlsx":
        return RedirectResponse("/export/exceptions.xlsx")
    if format == "exceptions-json":
        exceptions = db.query(ExceptionRequest).all()
        return JSONResponse(
            content=[{"id": e.id, "finding_id": e.finding_id, "status": e.status, "rationale": e.rationale, "risk_owner": e.risk_owner, "expiration_date": str(e.expiration_date) if e.expiration_date else None} for e in exceptions],
            headers={"Content-Disposition": "attachment; filename=exceptions.json"}
        )
    if format == "scorecard-pdf":
        return RedirectResponse("/export/scorecard.pdf")
    if format == "scorecard-json":
        data = weekly_scorecard(db)
        return JSONResponse(
            content=data,
            headers={"Content-Disposition": "attachment; filename=scorecard.json"}
        )
    if format == "scorecard-csv":
        data = weekly_scorecard(db)
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["Metric", "Value"])
        for k, v in data.items():
            if k != "generated":
                writer.writerow([k.replace("_", " ").title(), v])
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=scorecard_metrics.csv"}
        )
    return RedirectResponse("/scorecard")

@app.get("/export/findings.csv")
def export_findings_csv(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Finding).order_by(Finding.discovered_at.desc()).all()
    latest = ssvc_views.latest_decisions(db)
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["CVE", "Asset", "Severity", "Priority", "Status", "Owner", "Due Date", "Source", "Created By", "SSVC"])
    for f in items:
        writer.writerow([
            f.cve_id,
            f.asset.hostname if f.asset else "",
            f.severity or "",
            f.priority or "",
            f.status or "",
            f.owner or "",
            f.due_date.strftime("%Y-%m-%d") if f.due_date else "",
            f.source or "",
            f.created_by or "",
            ssvc_views.outcome_of(latest, f.cve_id)
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=findings.csv"}
    )

@app.get("/export/findings.xlsx")
def export_findings_xlsx(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Finding).order_by(Finding.discovered_at.desc()).all()
    latest = ssvc_views.latest_decisions(db)
    data = []
    for f in items:
        data.append({
            "CVE": f.cve_id,
            "Asset": f.asset.hostname if f.asset else "",
            "Severity": f.severity or "",
            "Priority": f.priority or "",
            "Status": f.status or "",
            "Owner": f.owner or "",
            "Due Date": f.due_date.strftime("%Y-%m-%d") if f.due_date else "",
            "Source": f.source or "",
            "Created By": f.created_by or "",
            "SSVC": ssvc_views.outcome_of(latest, f.cve_id)
        })
    df = pd.DataFrame(data)
    output = BytesIO()
    df.to_excel(output, index=False, engine="openpyxl")
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=findings.xlsx"}
    )

@app.get("/export/exceptions.csv")
def export_exceptions_csv(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).all()
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["CVE", "Asset", "Status", "Risk Owner", "Expiration", "Created By", "Decided By", "Rationale"])
    for e in items:
        writer.writerow([
            e.cve_id or (e.finding.cve_id if e.finding else ""),
            e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else ""),
            e.status or "",
            e.risk_owner or "",
            e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "",
            e.created_by or "",
            e.approved_by or "",
            e.rationale or ""
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=exceptions.csv"}
    )

@app.get("/export/exceptions.xlsx")
def export_exceptions_xlsx(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).all()
    data = []
    for e in items:
        data.append({
            "CVE": e.cve_id or (e.finding.cve_id if e.finding else ""),
            "Asset": e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else ""),
            "Status": e.status or "",
            "Risk Owner": e.risk_owner or "",
            "Expiration": e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "",
            "Created By": e.created_by or "",
            "Decided By": e.approved_by or "",
            "Rationale": e.rationale or ""
        })
    df = pd.DataFrame(data)
    output = BytesIO()
    df.to_excel(output, index=False, engine="openpyxl")
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=exceptions.xlsx"}
    )



@app.get("/justification", response_class=HTMLResponse)
def justification_page(
    request: Request,
    cve_id: str = Query(""),
    rationale: str = Query(""),
    compensating_controls: str = Query(""),
    severity: str = Query("High"),
    asset_criticality: str = Query("Medium"),
    db: Session = Depends(get_db)
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<link rel="stylesheet" href="/static/aegis-theme.css">
<meta charset="UTF-8">
<title>Justification - Wardline Aegis VRX</title>
<style>
:root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
.brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
.container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
.card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.25rem; margin-bottom:1.5rem; }}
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
<a href="/justification" class="{nav_active("/justification", request.url.path)}">Justification</a>
<a href="/timescope">TimeScope</a>
<a href="/scoreboard/auto">Auto Scoreboard</a>
<a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
<a href="/logout">Logout</a>
</nav>
</header>
<div class="container">
<div class="container">
<h1>Risk Justification</h1>
<p style="color:var(--muted);">Generate a residual-risk statement for an exception.</p>
<form method="post" action="/justification/generate">
<label>CVE ID</label>
<input name="cve_id" placeholder="CVE-YYYY-NNNN" required>
<label>Rationale</label>
<textarea name="rationale" rows="4" placeholder="Why is the exception needed?" required>{rationale}</textarea>
<label>Compensating Controls</label>
<textarea name="compensating_controls" rows="3" placeholder="WAF, segmentation, monitoring, etc.">{compensating_controls}</textarea>
<label>Severity</label>
<select name="severity">
<option>Critical</option><option selected>High</option><option>Medium</option><option>Low</option>
</select>
<label>Asset Criticality</label>
<select name="asset_criticality">
<option>Critical</option><option>High</option><option selected>Medium</option><option>Low</option>
</select>
<button type="submit">Generate Justification</button>
</form>
</div></body></html>"""

@app.post("/justification/generate", response_class=HTMLResponse)
def justification_generate(
    request: Request,
    cve_id: str = Form(...),
    rationale: str = Form(...),
    compensating_controls: str = Form(""),
    severity: str = Form("High"),
    asset_criticality: str = Form("Medium"),
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from app.services.ai import generate_risk_justification
    result = generate_risk_justification(
        cve_id=cve_id,
        rationale=rationale,
        compensating_controls=compensating_controls,
        severity=severity,
        asset_criticality=asset_criticality,
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<link rel="stylesheet" href="/static/aegis-theme.css">
<meta charset="UTF-8">
<title>Justification - Wardline Aegis VRX</title>
<style>
:root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
.brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
.container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
.card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.25rem; margin-bottom:1.5rem; }}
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
<a href="/justification" class="{nav_active("/justification", request.url.path)}">Justification</a>
<a href="/timescope">TimeScope</a>
<a href="/scoreboard/auto">Auto Scoreboard</a>
<a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
<a href="/logout">Logout</a>
</nav>
</header>
<div class="container">
<div class="container">
<h1>Risk Justification</h1>
<div class="card">
<h3>{cve_id}</h3>
<pre style="white-space:pre-wrap;">{result}</pre>
</div>
<p><a href="/justification">Generate another</a> - <a href="/exceptions">View Exceptions</a></p>
</div></body></html>"""

from app.backup import install_backup
install_backup(app, _admin_user, get_db, sessions)

from app.restore import install_restore
install_restore(app, _admin_user, get_db, sessions)

from app.ssvc_page import install_ssvc
install_ssvc(app, sessions, get_db)

from app.ssvc_assets import install_ssvc_assets
install_ssvc_assets(app, _admin_user, get_db, sessions)

from app.ssvc_list import install_ssvc_list
install_ssvc_list(app, _admin_user, get_db, sessions)

from app.ssvc_ai import install_ssvc_ai
install_ssvc_ai(app, get_db, sessions)
