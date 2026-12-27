"""The SSVC decision list: history, search, filters and archive. Only an admin can delete, and only what is already archived."""
from datetime import date
from html import escape
from urllib.parse import parse_qsl, quote, urlencode

from fastapi import Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from app.models import SSVCArchive, SSVCDecision, User
from app.shared import generate_csv, generate_xlsx

TONES = {"Act": "badge-red", "Attend": "badge-amber", "Track*": "badge-blue", "Track": "badge-green"}
PAGE_SIZE = 5
HEADERS = ["CVE", "Decision", "Exploitation", "Automatable", "Technical impact", "Mission", "Reason", "By", "When (UTC)"]
KEPT = ("q", "decision", "from", "to", "archived")  # the view to stay in while paging


def _export_row(d) -> dict:
    return dict(zip(HEADERS, (d.cve_id, d.outcome, d.exploitation, d.automatable, d.impact, d.mission,
                              d.reason, d.decided_by, f"{d.created_at:%Y-%m-%d %H:%M}")))


def _export_links(view: list) -> str:
    """Download buttons that keep the current search and archived view."""
    links = "".join(
        f'<a class="btn btn-secondary" href="{escape("/ssvc/export?" + urlencode(view + [("format", kind)]))}">{label}</a> '
        for kind, label in (("csv", "Export CSV"), ("xlsx", "Export Excel")))
    return f"<p>{links}</p>"


def _view(params) -> list:
    return [(key, params.get(key)) for key in KEPT if params.get(key)]


def _pager(view: list, page: int, pages: int) -> str:
    """Previous, numbered pages and next. Long lists show the ends and the pages nearby."""
    if pages < 2:
        return ""

    def link(number, label, current=False):
        address = escape("/ssvc?" + urlencode(view + [("page", number)]))
        kind = "btn" if current else "btn btn-secondary"
        mark = ' aria-current="page"' if current else ""
        return f'<a class="{kind}" href="{address}"{mark}>{label}</a>'

    parts, last = [], 0
    if page > 1:
        parts.append(link(page - 1, "&lsaquo;"))
    for number in sorted({1, pages} | {n for n in range(page - 2, page + 3) if 1 <= n <= pages}):
        if number > last + 1:
            parts.append("<span>&hellip;</span>")
        parts.append(link(number, number, number == page))
        last = number
    if page < pages:
        parts.append(link(page + 1, "&rsaquo;"))
    return f'<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-top:12px">{"".join(parts)}</div>'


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


def _delete_form(cve_id: str, back: str) -> str:
    """Shown only in the archived view, to admins."""
    ask = "return confirm('Permanently delete this CVE\\'s SSVC history? This cannot be undone.')"
    return (f'<form method="post" action="/ssvc/delete-forever" style="margin:6px 0 0" onsubmit="{ask}">'
            f'<input type="hidden" name="cve" value="{escape(cve_id)}">'
            f'<input type="hidden" name="back" value="{escape(back)}">'
            '<button class="btn btn-secondary" style="color:#ff7b72">Delete permanently</button></form>')


def _table(rows, action="", back="") -> str:
    body = ""
    for d in rows:
        button = ""
        if action:
            button = (f'<td><form method="post" action="/ssvc/{action.lower()}" style="margin:0">'
                      f'<input type="hidden" name="cve" value="{escape(d.cve_id)}">'
                      f'<input type="hidden" name="back" value="{escape(back)}">'
                      f'<button class="btn btn-secondary">{action}</button></form>'
                      f'{_delete_form(d.cve_id, back) if action == "Restore" else ""}</td>')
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
        '<button class="btn btn-secondary" title="Refresh the list" aria-label="Refresh the list" '
        'style="margin:0;padding:6px 9px;line-height:0">'
        '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M20 11a8 8 0 0 0-14.3-4.2L4 9"/><path d="M4 4v5h5"/>'
        '<path d="M4 13a8 8 0 0 0 14.3 4.2L20 15"/><path d="M20 20v-5h-5"/></svg></button>'
        '<button style="margin:0">Search</button><a class="btn btn-secondary" href="/ssvc">Reset</a></form>')
    title = "Archived CVEs" if archived else "Latest decision for each CVE"
    pages = max(1, -(-len(rows) // PAGE_SIZE))
    wanted = params.get("page", "1")
    page = min(max(int(wanted), 1), pages) if wanted.isdecimal() else 1
    start = (page - 1) * PAGE_SIZE
    shown = rows[start:start + PAGE_SIZE]
    view = _view(params)
    count = f"<p>Showing {start + 1}&ndash;{start + len(shown)} of {len(rows)}.</p>"
    back = urlencode(view + [("page", page)])
    content = (count + _table(shown, action, back) + _pager(view, page, pages)
               if rows else "<p>No decisions match.</p>")
    return f'<div class="card wide"><h3>{title}</h3>{filters}{_export_links(_view(params))}{content}</div>'


def install_ssvc_list(app, admin_user, get_db, sessions) -> None:
    def refused(request):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse("Admins only.", status_code=403)

    def done(message, back=""):
        view = [(k, v) for k, v in parse_qsl(back) if k in KEPT + ("page",)]
        return RedirectResponse("/ssvc?" + urlencode(view + [("msg", message)]), status_code=303)

    @app.get("/ssvc/export")
    def export(request: Request, db: Session = Depends(get_db)):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        p = request.query_params
        rows = find(db, p.get("q", ""), p.get("decision", ""), p.get("from", ""), p.get("to", ""),
                    p.get("archived") == "1")
        build = generate_xlsx if p.get("format") == "xlsx" else generate_csv
        name = "ssvc_archived" if p.get("archived") == "1" else "ssvc_decisions"
        kind = "xlsx" if p.get("format") == "xlsx" else "csv"
        media = ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                 if kind == "xlsx" else "text/csv")
        content = build([_export_row(d) for d in rows], HEADERS)
        if hasattr(content, "getvalue"):
            content = content.getvalue()
        return Response(content, media_type=media,
                        headers={"Content-Disposition": f"attachment; filename={name}.{kind}"})

    @app.post("/ssvc/delete-forever")
    def delete_forever(request: Request, cve: str = Form(...), back: str = Form(""), db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        newest = db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).order_by(SSVCDecision.id.desc()).first()
        hidden = db.query(SSVCArchive).filter(SSVCArchive.cve_id == cve).first()
        if not newest or not hidden or newest.id > hidden.through_id:
            return done("Archive a CVE before deleting it.", back)
        count = db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).delete()
        db.delete(hidden)
        db.commit()
        return done(f"Permanently deleted {cve} ({count} SSVC decision(s)).", back)

    @app.post("/ssvc/archive")
    def archive(request: Request, cve: str = Form(...), back: str = Form(""), db: Session = Depends(get_db)):
        me = admin_user(request, db)
        if not me:
            return refused(request)
        newest = db.query(SSVCDecision).filter(SSVCDecision.cve_id == cve).order_by(SSVCDecision.id.desc()).first()
        if not newest:
            return done("Nothing to archive.", back)
        row = db.query(SSVCArchive).filter(SSVCArchive.cve_id == cve).first() or SSVCArchive(cve_id=cve)
        row.through_id, row.archived_by = newest.id, me.username
        db.add(row)
        db.commit()
        return done(f"Archived {cve}. Its history is kept.", back)

    @app.post("/ssvc/restore")
    def unarchive(request: Request, cve: str = Form(...), back: str = Form(""), db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        db.query(SSVCArchive).filter(SSVCArchive.cve_id == cve).delete()
        db.commit()
        return done(f"Restored {cve} to the list.", back)
