"""Encrypted backups: AES-256-GCM with a key derived from a passphrase by scrypt.

File layout: MAGIC + salt (16 bytes) + nonce (12 bytes) + encrypted, gzipped JSON.
The AI provider settings (which hold API keys) are deliberately left out.
"""
import gzip
import io
import json
import os
from datetime import date, datetime
from html import escape
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from fastapi import Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from passlib.context import CryptContext
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import Base
from app.security import cleared, failed, locked
from app.services.prioritization import load_sla

MAGIC = b"AEGISBK1"
MIN_PASSPHRASE = 14
MAX_UPLOAD = 50 * 1024 * 1024
MAX_UNPACKED = 500 * 1024 * 1024


def _key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode("utf-8"))


def _plain(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    raise TypeError(f"Cannot back up a value of type {type(value).__name__}")


def create_backup(db: Session, passphrase: str) -> bytes:
    data = {
        "format": 1,
        "created": datetime.utcnow().isoformat(timespec="seconds"),
        "tables": {t.name: [dict(row) for row in db.execute(select(t)).mappings()]
                   for t in Base.metadata.sorted_tables},
        "settings": {"sla": load_sla()},
    }
    packed = gzip.compress(json.dumps(data, default=_plain).encode("utf-8"))
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(passphrase, salt)).encrypt(nonce, packed, MAGIC)


def open_backup(blob: bytes, passphrase: str) -> dict:
    """Decrypt a backup. Raises ValueError if it is not ours, was altered, or the passphrase is wrong."""
    if len(blob) < 52 or not blob.startswith(MAGIC):
        raise ValueError("This is not a Wardline Aegis VRX backup file.")
    salt, nonce, sealed = blob[8:24], blob[24:36], blob[36:]
    try:
        packed = AESGCM(_key(passphrase, salt)).decrypt(nonce, sealed, MAGIC)
    except InvalidTag:
        raise ValueError("Wrong passphrase, or the file was changed or damaged.") from None
    raw = gzip.GzipFile(fileobj=io.BytesIO(packed)).read(MAX_UNPACKED + 1)
    if len(raw) > MAX_UNPACKED:
        raise ValueError("This backup is too large to open.")
    return json.loads(raw)


def _page(message: str) -> str:
    note = f'<div class="card"><strong>{escape(message)}</strong></div>' if message else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Backup</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>.card {{ max-width:620px; margin:1.5rem auto; }} label {{ display:block; margin:.8rem 0 .3rem; }}
input {{ width:100%; box-sizing:border-box; }} button {{ margin-top:1rem; }}</style></head>
<body>
{note}
<div class="card">
<h2>Create encrypted backup</h2>
<p>Includes CVEs, assets, evidence, assessments, findings, exceptions, deadlines and user accounts.
AI API keys are not included.</p>
<p><strong>The app does not save your passphrase. If you lose it, the backup cannot be opened.</strong></p>
<form method="post" action="/settings/backup/export">
<label>Your login password</label><input type="password" name="password" required autocomplete="current-password">
<label>New backup passphrase (at least {MIN_PASSPHRASE} characters)</label>
<input type="password" name="passphrase" minlength="{MIN_PASSPHRASE}" required autocomplete="new-password">
<label>Repeat the passphrase</label><input type="password" name="confirm" minlength="{MIN_PASSPHRASE}" required autocomplete="new-password">
<button>Download backup</button>
</form>
</div>
<div class="card">
<h2>Check a backup file</h2>
<p>Confirms that a file opens with its passphrase. Nothing is changed.</p>
<form method="post" action="/settings/backup/verify" enctype="multipart/form-data">
<label>Backup file</label><input type="file" name="file" accept=".aegisbak" required>
<label>Backup passphrase</label><input type="password" name="passphrase" required autocomplete="off">
<button>Check backup</button>
</form>
</div>
<div class="card">
<h2>Restore from a backup</h2>
<p>Step 1 of 2: open the file and preview it. Nothing changes until you confirm on the next page.</p>
<form method="post" action="/settings/backup/restore" enctype="multipart/form-data">
<label>Backup file</label><input type="file" name="restore_file" accept=".aegisbak" required>
<label>Backup passphrase</label><input type="password" name="restore_passphrase" required autocomplete="off">
<button>Preview restore</button>
</form>
<p><a href="/settings">Back to Settings</a></p>
</div>
</body></html>"""


def install_backup(app, admin_user, get_db, sessions) -> None:
    def back(message):
        return RedirectResponse("/settings/backup?msg=" + quote(message), status_code=303)

    def refused(request):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse("Admins only.", status_code=403)

    @app.get("/settings/backup", response_class=HTMLResponse)
    def backup_page(request: Request, msg: str = Query(""), db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        return HTMLResponse(_page(msg), headers={"Cache-Control": "no-store"})

    @app.post("/settings/backup/export")
    def backup_export(request: Request, password: str = Form(...), passphrase: str = Form(...),
                      confirm: str = Form(...), db: Session = Depends(get_db)):
        me = admin_user(request, db)
        if not me:
            return refused(request)
        key = (me.username.lower(), "backup")
        if locked(key):
            return back("Too many failed attempts. Wait 15 minutes.")
        if not CryptContext(schemes=["bcrypt"], deprecated="auto").verify(password, me.hashed_password):
            failed(key)
            return back("Login password incorrect. No backup was made.")
        cleared(key)
        if len(passphrase) < MIN_PASSPHRASE:
            return back(f"The passphrase needs at least {MIN_PASSPHRASE} characters.")
        if passphrase != confirm:
            return back("The two passphrases do not match.")
        if passphrase == password:
            return back("Use a passphrase that is different from your login password.")
        name = f"aegis-backup-{datetime.utcnow():%Y%m%d-%H%M%S}.aegisbak"
        return Response(create_backup(db, passphrase), media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{name}"',
                                 "Cache-Control": "no-store"})

    @app.post("/settings/backup/verify")
    def backup_verify(request: Request, passphrase: str = Form(...), file: UploadFile = File(...),
                      db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        blob = file.file.read(MAX_UPLOAD + 1)
        if len(blob) > MAX_UPLOAD:
            return back("That file is too large.")
        try:
            data = open_backup(blob, passphrase)
            counts = ", ".join(f"{len(rows)} {table.replace('_', ' ')}" for table, rows in data["tables"].items())
            return back(f"Backup is good. Created {data['created'].replace('T', ' ')} UTC. Contains: {counts}.")
        except ValueError as e:
            return back(str(e))
