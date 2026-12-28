"""Pages and actions: login."""
from fastapi import APIRouter
from fastapi import Depends
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.models import User
from app.security import cleared
from app.security import DEFAULT_PASSWORDS, must_change
from app.security import failed
from app.database import get_db
from app.security import locked
import os
from urllib.parse import quote
from app.shared import sessions
from app.shared import _hash_password

router = APIRouter()
_DUMMY_HASH = _hash_password(os.urandom(16).hex())


@router.get("/login", response_class=HTMLResponse)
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


@router.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    key = (username.lower(), request.client.host if request.client else "")
    if locked(key):
        return RedirectResponse("/login?error=" + quote("Too many failed attempts. Wait 15 minutes."), status_code=303)
    from passlib.context import CryptContext
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    user = db.query(User).filter(User.username == username).first()
    short_enough = len(password.encode()) <= 72
    matches = short_enough and pwd_context.verify(password, user.hashed_password if user else _DUMMY_HASH)
    if user and not user.disabled and matches:
        network = os.getenv("WARDLINE_ADDRESS", "localhost") != "localhost"
        if network and password in DEFAULT_PASSWORDS:
            return RedirectResponse("/login?error=" + quote("Default password blocked in network mode. Change it in local mode first."), status_code=303)
        sid = os.urandom(16).hex()
        cleared(key)
        sessions[sid] = username
        if password in DEFAULT_PASSWORDS:
            must_change.add(sid)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie("session", sid, httponly=True, samesite="strict", secure=request.url.scheme == "https")
        return resp
    failed(key)
    return RedirectResponse("/login?error=Invalid+username+or+password", status_code=303)


@router.get("/logout")
def logout(request: Request):
    sid = request.cookies.get("session")
    if sid in sessions:
        del sessions[sid]
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("session")
    return resp
