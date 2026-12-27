"""Pages and actions: users."""
from fastapi import APIRouter
from fastapi import Depends
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.models import User
from app.shared import _admin_user
from app.shared import _hash_password
from app.shared import _password_ok
from app.shared import _users_back
from app.database import get_db
from app.shared import sessions

router = APIRouter()


@router.get("/users", response_class=HTMLResponse)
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


@router.post("/users/delete")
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


@router.post("/users/add")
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


@router.post("/users/role")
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


@router.post("/users/disable")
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


@router.post("/users/password")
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
