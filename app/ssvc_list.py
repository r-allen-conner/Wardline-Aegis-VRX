"""The SSVC decision list: history, search, filters and archive. Nothing is ever deleted here."""
from datetime import date
from html import escape
from urllib.parse import quote

from fastapi import Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.models import SSVCArchive, SSVCDecision, User

TONES = {"Act": "badge-red", "Attend": "badge-amber", "Track*": "badge-blue", "Track": "badge-green"}
LIMIT = 100


def _day(value: str) -> str:
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        return ""


def find(db: Session, search="", decision="", since="", until="", archived=False) -> list:
    """Latest decision for each CVE, newest first, after the filters."""
    latest = {}
    for row in db.query(SSVCDecision).order_by(SSVCDecision.id.desc()):
        latest.setdefault(row.cve_id, row)
    hidden = {a.cve_id: a.through_id for a in db.query(SSVCArchive)}
    rows = []
    for row in latest.values():
        day = row.created_at.date().isoformat()
        if (row.id <= hidden.get(row.cve_id, 0)) != archived:
            continue
        if search.strip().upper() not in row.cve_id.upper() or (decision and row.outcome != decision):
            continue
        if (_day(since) and day < _day(since)) or (_day(until) and day > _day(until)):
            continue
        rows.append(row)
    return rows


def _table(rows, action="") -> str:
    body = ""
    for d in rows:
        button = ""
        if action:
            button = (f'<td><form method="post" action="/ssvc/{action.lower()}" style="margin:0">'
                      f'<input type="hidden" name="cve" value="{escape(d.cve_id)}">'
                      f'<button class="btn btn-secondary">{action}</button></form></td>')
        body += (f'<tr><td><a href="/ssvc?cve={quote(d.cve_id)}">{escape(d.cve_id)}</a></td>'
                 f'<td><span class="badge {TONES.get(d.outcome, "badge-grey")}">{escape(d.outcome)}</span></td>'
                 f'<td>{escape(d.exploitation)} / {escape(d.automatable)} / {escape(d.impact)} / {escape(d.mission)}</td>'
                 f'<td>{escape(d.reason)}</td><td>{escape(d.decided_by)}</td>'
                 f'<td>{d.created_at:%Y-%m-%d %H:%M} UTC</td>{button}</tr>')
    extra = "<th></th>" if action else ""
    return ('<div style="overflow-x:auto"><table><tr><th>CVE</th><th>Decision</th>'
            '<th>Exploit / Auto / Impact / Mission</th><th>Reason</th><th>By</th><th>When</th>'
            f'{extra}</tr>{body}</table></div>')


def render_list(db: Session, cve: str, params, username: str) -> str:
    if cve:
        rows = db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).order_by(SSVCDecision.id.desc()).all()
        content = _table(rows) if rows else "<p>No decisions saved yet.</p>"
        return (f'<div class="card wide"><h3>History for {escape(cve)}</h3>{content}'
                '<p><a href="/ssvc">Back to all decisions</a></p></div>')

    search, decision = params.get("q", ""), params.get("decision", "")
    since, until = params.get("from", ""), params.get("to", "")
    archived = params.get("archived") == "1"
    user = db.query(User).filter(User.username == username).first()
    action = ("Restore" if archived else "Archive") if user and user.role == "admin" else ""
    rows = find(db, search, decision, since, until, archived)

    options = "".join(f'<option value="{v}"{" selected" if v == decision else ""}>{v or "All"}</option>'
                      for v in ("",) + tuple(TONES))
    box = 'style="display:flex;flex-direction:column;gap:4px"'
    filters = (
        '<form method="get" action="/ssvc" style="display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end">'
        f'<label {box}>CVE search<input type="text" name="q" value="{escape(search)}" placeholder="e.g. 2021-44228"></label>'
        f'<label {box}>Decision<select name="decision">{options}</select></label>'
        f'<label {box}>From<input type="date" name="from" value="{_day(since)}"></label>'
        f'<label {box}>To<input type="date" name="to" value="{_day(until)}"></label>'
        f'<label><input type="checkbox" name="archived" value="1"{" checked" if archived else ""}> Show archived</label>'
        '<button style="margin:0">Search</button><a class="btn btn-secondary" href="/ssvc">Reset</a></form>')
    title = "Archived CVEs" if archived else "Latest decision for each CVE"
    count = f"<p>Showing {min(len(rows), LIMIT)} of {len(rows)}.</p>"
    content = count + _table(rows[:LIMIT], action) if rows else "<p>No decisions match.</p>"
    return f'<div class="card wide"><h3>{title}</h3>{filters}{content}</div>'


def install_ssvc_list(app, admin_user, get_db, sessions) -> None:
    def refused(request):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse("Admins only.", status_code=403)

    def done(message):
        return RedirectResponse("/ssvc?msg=" + quote(message), status_code=303)

    @app.post("/ssvc/archive")
    def archive(request: Request, cve: str = Form(...), db: Session = Depends(get_db)):
        me = admin_user(request, db)
        if not me:
            return refused(request)
        newest = db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).order_by(SSVCDecision.id.desc()).first()
        if not newest:
            return done("Nothing to archive.")
        row = db.query(SSVCArchive).filter(SSVCArchive.cve_id == cve).first() or SSVCArchive(cve_id=cve)
        row.through_id, row.archived_by = newest.id, me.username
        db.add(row)
        db.commit()
        return done(f"Archived {cve}. Its history is kept.")

    @app.post("/ssvc/restore")
    def unarchive(request: Request, cve: str = Form(...), db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        db.query(SSVCArchive).filter(SSVCArchive.cve_id == cve).delete()
        db.commit()
        return done(f"Restored {cve} to the list.")
