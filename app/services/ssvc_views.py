"""Show the latest SSVC decision on lists, the Dashboard and in exports."""
from html import escape
from urllib.parse import quote

from app.models import CVE, SSVCDecision

TONES = {"Act": "badge-red", "Attend": "badge-amber", "Track*": "badge-blue", "Track": "badge-green"}
COLUMNS = ["ssvc_decision", "ssvc_reason", "ssvc_decided_by", "ssvc_decided_at"]


def latest_decisions(db) -> dict:
    """Newest decision for each CVE."""
    latest = {}
    for row in db.query(SSVCDecision).order_by(SSVCDecision.id):
        latest[row.cve_id] = row
    return latest


def cell(latest: dict, cve_id: str) -> str:
    link = f"/ssvc?cve={quote(cve_id)}"
    row = latest.get(cve_id)
    if not row:
        return f'<a class="aegis-action" href="{link}">Decide</a>'
    return f'<a href="{link}"><span class="badge {TONES.get(row.outcome, "badge-grey")}">{escape(row.outcome)}</span></a>'


def _safe(value: str) -> str:
    """Stop a spreadsheet from running typed text as a formula."""
    return "'" + value if value.startswith(("=", "+", "-", "@", "\t", "\r")) else value


def export_columns(row) -> dict:
    if not row:
        return dict.fromkeys(COLUMNS, "")
    return dict(zip(COLUMNS, (row.outcome, _safe(row.reason), _safe(row.decided_by),
                              f"{row.created_at:%Y-%m-%d %H:%M} UTC")))


def outcome_of(latest: dict, cve_id: str) -> str:
    return latest[cve_id].outcome if cve_id in latest else ""


def dashboard_cards(db) -> str:
    latest = latest_decisions(db)
    tracked = [c.cve_id for c in db.query(CVE)]
    counts = dict.fromkeys(TONES, 0)
    for cve_id in tracked:
        if cve_id in latest and latest[cve_id].outcome in counts:
            counts[latest[cve_id].outcome] += 1
    cards = [(f'<span class="badge {TONES[name]}" style="font-size:inherit">{n}</span>', f"SSVC: {name}")
             for name, n in counts.items()]
    cards.append((str(len(tracked) - sum(counts.values())), "Not yet decided"))
    return '<div class="cards">' + "".join(
        f'<div class="card"><h3>{number}</h3><p><a href="/ssvc">{label}</a></p></div>'
        for number, label in cards) + "</div>"
