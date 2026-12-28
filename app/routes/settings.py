"""Pages and actions: settings."""
from app.security import h
from fastapi import APIRouter
from app.database import Base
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
from app.models import User
from app.shared import _admin_user
from app.services.prioritization import calculate_priority
from app.security import cleared
from app.security import must_change
from app.database import engine
from app.security import failed
from app.services.ai import get_ai_provider
from app.database import get_db
from app.security import locked
from urllib.parse import quote
from app.shared import require_auth
from app.services.ai.factory import save_ai_config
from app.shared import sessions
from app.shared import _password_ok

router = APIRouter()


@router.get("/settings", response_class=HTMLResponse)
def settings_hub(request: Request, msg: str = Query(None), error: str = Query(None)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    flash = ""
    if msg:
        flash = f'<p style="background:rgba(46,160,67,0.12); border:1px solid rgba(46,160,67,0.4); color:#7ee787; padding:0.75rem; border-radius:8px;">{h(msg.replace("+", " "))}</p>'
    if error:
        flash = f'<p style="background:rgba(215,58,73,0.12); border:1px solid rgba(215,58,73,0.4); color:#ff7b72; padding:0.75rem; border-radius:8px;">{h(error.replace("+", " "))}</p>'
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


@router.get("/settings/password", response_class=HTMLResponse)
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


@router.post("/settings/password")
def change_password(request: Request, current: str = Form(...), new_password: str = Form(...), confirm: str = Form(...), db: Session = Depends(get_db)):
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    try:
        user_info = require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if new_password != confirm:
        return RedirectResponse("/settings/password?error=Passwords+do+not+match", status_code=303)
    if not _password_ok(new_password):
        return RedirectResponse("/settings/password?error=" + quote("Use 12 to 72 characters, not a default password."), status_code=303)
    username = user_info if isinstance(user_info, str) else user_info.get("username")
    user = db.query(User).filter(User.username == username).first()
    key = (username.lower(), "password-change")
    if locked(key):
        return RedirectResponse("/settings/password?error=" + quote("Too many failed attempts. Wait 15 minutes."), status_code=303)
    if not user or len(current.encode()) > 72 or not pwd_context.verify(current, user.hashed_password):
        failed(key)
        return RedirectResponse("/settings/password?error=Current+password+incorrect", status_code=303)
    user.hashed_password = pwd_context.hash(new_password)
    db.commit()
    cleared(key)
    mine = request.cookies.get("session")
    must_change.discard(mine)
    for sid, name in list(sessions.items()):
        if name == username and sid != mine:
            del sessions[sid]
    return RedirectResponse("/settings?msg=Password+updated+successfully", status_code=303)


@router.get("/settings/reset", response_class=HTMLResponse)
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


@router.post("/settings/reset")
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


@router.get("/settings/sla", response_class=HTMLResponse)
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


@router.post("/settings/sla")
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


@router.get("/settings/ai", response_class=HTMLResponse)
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
            <p>Current provider: <strong>{h(current.name())}</strong> — Available: {"Yes" if current.is_available() else "No"}</p>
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


@router.post("/settings/ai")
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
