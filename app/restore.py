"""Restore an encrypted backup: preview, confirm, safety copy, then all or nothing."""
import os
import secrets
import time
from datetime import date, datetime
from html import escape
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from passlib.context import CryptContext
from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from app.backup import MAX_UPLOAD, create_backup, open_backup
from app.database import Base
from app.security import cleared, failed, locked
from app.services.prioritization import SEVERITIES, save_sla

SAFETY_DIR = Path(os.getenv("SAFETY_DIR", "data/safety"))
WAIT_SECONDS = 10 * 60
_pending = {}  # held in memory only, between preview and confirm


def _value(column, value):
    """Check one value against its column type and convert dates back."""
    if value is None:
        return None
    wanted = column.type.python_type
    if wanted in (datetime, date) and isinstance(value, str):
        return wanted.fromisoformat(value)
    if wanted is float and type(value) is int:
        return float(value)
    if type(value) is wanted:
        return value
    raise ValueError(f"Unexpected value in {column.table.name}.{column.name}.")


def prepare(data: dict):
    """Validate everything before anything is changed. Returns (tables, deadline settings)."""
    try:
        if data["format"] != 1:
            raise ValueError("This backup was made by a different version of the app.")
        known = {t.name: t for t in Base.metadata.sorted_tables}
        if set(data["tables"]) - set(known):
            raise ValueError("This backup was made by a newer version of the app.")
        tables = {}
        for name, rows in data["tables"].items():
            columns = known[name].columns
            tables[name] = []
            for row in rows:
                if set(row) - set(columns.keys()):
                    raise ValueError("This backup was made by a newer version of the app.")
                tables[name].append({k: _value(columns[k], v) for k, v in row.items()})
        sla = {s: {k: int(data["settings"]["sla"][s][k]) for k in ("normal", "kev")} for s in SEVERITIES}
        if not all(1 <= v <= 365 for d in sla.values() for v in d.values()):
            raise ValueError("The deadline settings in this backup are not valid.")
    except (KeyError, TypeError, AttributeError):
        raise ValueError("This backup file is not complete.") from None
    return tables, sla


def apply_restore(db: Session, tables: dict, replace_users: bool) -> None:
    """Replace the data in one transaction. Any error leaves the database as it was."""
    names = [t for t in Base.metadata.sorted_tables if replace_users or t.name != "users"]
    if replace_users and not any(u.get("role") == "admin" and not u.get("disabled") for u in tables.get("users", [])):
        raise ValueError("This backup has no active admin account, so accounts cannot be replaced.")
    try:
        for table in reversed(names):
            db.execute(delete(table))
        for table in names:
            for row in tables.get(table.name, []):
                db.execute(insert(table).values(**row))
        db.commit()
    except Exception:
        db.rollback()
        raise ValueError("The backup could not be loaded. Nothing was changed.") from None


def install_restore(app, admin_user, get_db, sessions) -> None:
    def back(message):
        return RedirectResponse("/settings/backup?msg=" + quote(message), status_code=303)

    def refused(request):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse("Admins only.", status_code=403)

    def confirm_page(token, message, data, tables, db):
        rows = "".join(
            f"<tr><td>{escape(t.name.replace('_', ' ').title())}</td>"
            f"<td>{db.scalar(select(func.count()).select_from(t))}</td>"
            f"<td>{len(tables.get(t.name, []))}</td></tr>"
            for t in Base.metadata.sorted_tables)
        note = f"<p><strong>{escape(message)}</strong></p>" if message else ""
        created = escape(str(data.get("created", "")).replace("T", " "))
        return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Confirm restore</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>.card {{ max-width:620px; margin:1.5rem auto; }} label {{ display:block; margin:.8rem 0 .3rem; }}
input[type=password] {{ width:100%; box-sizing:border-box; }} button {{ margin-top:1rem; }}</style></head>
<body>
<div class="card">
<h2>Confirm restore</h2>
{note}
<p>Backup created {created} UTC. Step 2 of 2.</p>
<table><tr><th>Records</th><th>Now</th><th>In backup</th></tr>{rows}</table>
<p><strong>Your current data will be replaced.</strong> A safety copy is saved first in the data/safety folder,
encrypted with the same passphrase. Everyone will be signed out.</p>
<form method="post" action="/settings/backup/restore/confirm">
<input type="hidden" name="token" value="{token}">
<label><input type="checkbox" name="replace_users" value="yes"> Also replace user accounts</label>
<p>Leave unticked to keep today's accounts. Tick it to recover after a factory reset.
It also brings back old passwords and any users you have since disabled or deleted.</p>
<label>Your login password</label><input type="password" name="password" required autocomplete="current-password">
<button class="aegis-danger">Restore now</button>
</form>
<p><a href="/settings/backup">Cancel</a></p>
</div>
</body></html>""", headers={"Cache-Control": "no-store"})

    def current(request, token):
        for key in [k for k, v in _pending.items() if time.time() - v["at"] > WAIT_SECONDS]:
            del _pending[key]
        item = _pending.get(token)
        return item if item and item["session"] == request.cookies.get("session") else None

    @app.post("/settings/backup/restore")
    def restore_preview(request: Request, restore_passphrase: str = Form(...), restore_file: UploadFile = File(...),
                        db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        blob = restore_file.file.read(MAX_UPLOAD + 1)
        if len(blob) > MAX_UPLOAD:
            return back("That file is too large.")
        try:
            data = open_backup(blob, restore_passphrase)
            tables, sla = prepare(data)
        except ValueError as e:
            return back(str(e))
        _pending.clear()
        token = secrets.token_urlsafe(24)
        _pending[token] = {"at": time.time(), "session": request.cookies.get("session"),
                           "data": data, "tables": tables, "sla": sla, "passphrase": restore_passphrase}
        return confirm_page(token, "", data, tables, db)

    @app.post("/settings/backup/restore/confirm")
    def restore_confirm(request: Request, token: str = Form(...), password: str = Form(...),
                        replace_users: str = Form(""), db: Session = Depends(get_db)):
        me = admin_user(request, db)
        if not me:
            return refused(request)
        item = current(request, token)
        if not item:
            return back("That preview has expired. Choose the file again.")
        key = (me.username.lower(), "restore")
        if locked(key):
            return back("Too many failed attempts. Wait 15 minutes.")
        if not CryptContext(schemes=["bcrypt"], deprecated="auto").verify(password, me.hashed_password):
            failed(key)
            return confirm_page(token, "Login password incorrect. Nothing was changed.", item["data"], item["tables"], db)
        cleared(key)
        del _pending[token]
        try:
            SAFETY_DIR.mkdir(parents=True, exist_ok=True)
            safety = SAFETY_DIR / f"before-restore-{datetime.utcnow():%Y%m%d-%H%M%S-%f}.aegisbak"
            safety.write_bytes(create_backup(db, item["passphrase"]))
        except OSError:
            return back("Could not save the safety copy, so nothing was changed.")
        try:
            apply_restore(db, item["tables"], replace_users == "yes")
        except ValueError as e:
            return back(str(e))
        save_sla(item["sla"])
        sessions.clear()
        response = RedirectResponse("/login?msg=" + quote("Restore complete. Please sign in."), status_code=303)
        response.delete_cookie("session")
        return response
