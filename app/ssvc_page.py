"""SSVC page: calculate a decision, save it for a CVE, and show the history."""
from html import escape
from urllib.parse import quote

from fastapi import Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.models import CVE, SSVCDecision
from app.services.ssvc import decide
from app.services.ssvc_suggest import suggest_for
from app.ssvc_assets import default_mission

QUESTIONS = (
    ("exploitation", "Exploitation", "Is it being exploited?", (
        ("none", "None: no known exploit or proof of concept"),
        ("poc", "Public PoC: exploit code or a well-known method exists"),
        ("active", "Active: reliable reports of real attacks (for example, listed in KEV)"))),
    ("automatable", "Automatable", "Can an attacker reliably automate the attack, from finding targets to exploiting them?", (
        ("no", "No"), ("yes", "Yes"))),
    ("impact", "Technical impact", "How much control or information does an attacker gain?", (
        ("partial", "Partial: limited control or limited exposure"),
        ("total", "Total: full control, or all information exposed"))),
    ("mission", "Mission and well-being", "How much do essential functions and public safety depend on the affected system?", (
        ("low", "Low: minimal mission role and minimal public impact"),
        ("medium", "Medium: supports essential functions, without irreversible harm"),
        ("high", "High: essential to the mission, or harm could be irreversible"))),
)
OUTCOMES = {
    "Track": ("badge-green", "No action needed now. Keep watching, and fix within normal update timelines."),
    "Track*": ("badge-blue", "Watch closely for changes. Fix within normal update timelines."),
    "Attend": ("badge-amber", "Raise to a supervisor. Fix sooner than normal."),
    "Act": ("badge-red", "Raise to leadership and agree a response. Fix as soon as possible."),
}
MAX_REASON = 2000


def _badge(outcome: str) -> str:
    return f'<span class="badge {OUTCOMES.get(outcome, ("badge-grey",))[0]}">{escape(outcome)}</span>'


def _history(db: Session, cve: str) -> str:
    """All decisions for one CVE, or the latest decision for each CVE."""
    query = db.query(SSVCDecision).order_by(SSVCDecision.id.desc())
    if cve:
        rows = query.filter(SSVCDecision.cve_id == cve).all()
    else:
        latest = {}
        for d in query.all():
            latest.setdefault(d.cve_id, d)
        rows = list(latest.values())
    title = f"History for {escape(cve)}" if cve else "Latest decision for each CVE"
    if not rows:
        return f'<div class="card wide"><h3>{title}</h3><p>No decisions saved yet.</p></div>'
    body = "".join(
        f'<tr><td><a href="/ssvc?cve={quote(d.cve_id)}">{escape(d.cve_id)}</a></td><td>{_badge(d.outcome)}</td>'
        f'<td>{escape(d.exploitation)} / {escape(d.automatable)} / {escape(d.impact)} / {escape(d.mission)}</td>'
        f'<td>{escape(d.reason)}</td><td>{escape(d.decided_by)}</td>'
        f'<td>{d.created_at:%Y-%m-%d %H:%M} UTC</td></tr>' for d in rows)
    return (f'<div class="card wide"><h3>{title}</h3><div style="overflow-x:auto"><table>'
            f'<tr><th>CVE</th><th>Decision</th><th>Exploit / Auto / Impact / Mission</th><th>Reason</th>'
            f'<th>By</th><th>When</th></tr>{body}</table></div></div>')


def install_ssvc(app, sessions, get_db) -> None:
    @app.get("/ssvc", response_class=HTMLResponse)
    def ssvc_calculator(request: Request, cve: str = Query(""), exploitation: str = Query(""),
                        automatable: str = Query(""), impact: str = Query(""), mission: str = Query(""),
                        msg: str = Query(""), suggest: str = Query(""), db: Session = Depends(get_db)):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login")
        tracked = [row.cve_id for row in db.query(CVE).order_by(CVE.cve_id).all()]
        cve = cve.strip().upper()
        chosen = {"exploitation": exploitation, "automatable": automatable, "impact": impact, "mission": mission}

        hints = ""
        if suggest:
            # replace all answers, so nothing left over from another CVE is kept
            chosen = dict.fromkeys(chosen, "")
            if cve in tracked:
                row = db.query(CVE).filter(CVE.cve_id == cve).first()
                answers, notes = suggest_for(cve, bool(row.kev))
                chosen.update(answers)
                mission_value, mission_note = default_mission(db, cve)
                chosen["mission"] = mission_value
                notes.append(mission_note)
                notes.append("Check each answer before you save.")
            else:
                notes = ["Choose a CVE first."]
            hints = '<div class="card"><h3>Suggested answers</h3>' + "".join(
                f"<p>{escape(n)}</p>" for n in notes) + "</div>"

        options = "".join(f'<option value="{escape(c)}"{" selected" if c == cve else ""}>{escape(c)}</option>'
                          for c in tracked)
        fields = ('<label>CVE</label><div class="hint">Choose a tracked CVE to save the decision. '
                  'Leave empty to only calculate.</div>'
                  f'<select name="cve"><option value="">Choose...</option>{options}</select>'
                  '<button class="btn btn-secondary" name="suggest" value="1" formnovalidate '
                  'style="margin-top:.6rem">Suggest answers</button>')
        for name, label, question, choices in QUESTIONS:
            opts = "".join(f'<option value="{v}"{" selected" if chosen[name] == v else ""}>{t}</option>'
                           for v, t in choices)
            fields += (f'<label>{label}</label><div class="hint">{question}</div>'
                       f'<select name="{name}" required><option value="">Choose...</option>{opts}</select>')

        result = ""
        try:
            outcome = decide(*chosen.values())
        except ValueError:
            pass
        else:
            tone, meaning = OUTCOMES[outcome]
            if cve in tracked:
                hidden = "".join(f'<input type="hidden" name="{k}" value="{v}">' for k, v in chosen.items())
                save = (f'<form method="post" action="/ssvc/save"><input type="hidden" name="cve" value="{escape(cve)}">{hidden}'
                        f'<label>Reason for these answers (required)</label>'
                        f'<textarea name="reason" rows="3" maxlength="{MAX_REASON}" required></textarea>'
                        f'<button>Save decision for {escape(cve)}</button></form>')
            else:
                save = "<p>To save it, choose a CVE below and get the decision again.</p>"
            result = (f'<div class="card"><h3>Decision</h3><p><span class="badge {tone}" id="ssvc-outcome">{outcome}</span></p>'
                      f'<p>{meaning}</p>{save}</div>')

        note = f'<div class="card"><strong>{escape(msg)}</strong></div>' if msg else ""
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>SSVC</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>.card {{ max-width:640px; margin:1.5rem auto; }} .card.wide {{ max-width:none; }}
label {{ display:block; margin-top:1rem; font-weight:600; }}
.hint {{ opacity:.75; font-size:.85rem; margin:.15rem 0 .35rem; }} select, textarea {{ width:100%; box-sizing:border-box; }}
button {{ margin-top:1.25rem; }} #ssvc-outcome {{ font-size:1.4rem; padding:.4rem 1rem; }}</style></head>
<body>
{note}{hints}{result}
<div class="card">
<h2>SSVC Calculator</h2>
<p>CISA decision tree. Answer all four questions.</p>
<p><a href="/ssvc/assets">Mission impact per asset (admin)</a> &middot; <a href="https://github.com/r-allen-conner/Wardline-Aegis-VRX/blob/main/docs/SSVC_Guide.md" target="_blank" rel="noopener">Analyst guide</a></p>
<form method="get" action="/ssvc">{fields}<div style="display:flex;justify-content:space-between;align-items:center;margin-top:1.25rem"><button style="margin:0">Get decision</button><a class="btn btn-secondary" href="/ssvc">Clear</a></div></form>
</div>
{_history(db, cve)}
</body></html>"""

    @app.post("/ssvc/save")
    def ssvc_save(request: Request, cve: str = Form(...), exploitation: str = Form(...),
                  automatable: str = Form(...), impact: str = Form(...), mission: str = Form(...),
                  reason: str = Form(""), db: Session = Depends(get_db)):
        username = sessions.get(request.cookies.get("session"))
        if not username:
            return RedirectResponse("/login", status_code=303)

        def back(message):
            return RedirectResponse(f"/ssvc?cve={quote(cve)}&msg={quote(message)}", status_code=303)

        reason = reason.strip()
        try:
            outcome = decide(exploitation, automatable, impact, mission)  # never trust a posted outcome
        except ValueError:
            return back("Not saved: unknown answer.")
        if not db.query(CVE).filter(CVE.cve_id == cve).first():
            return back("Not saved: that CVE is not tracked.")
        if not reason or len(reason) > MAX_REASON:
            return back(f"Not saved: give a reason of up to {MAX_REASON} characters.")
        db.add(SSVCDecision(cve_id=cve, exploitation=exploitation, automatable=automatable, impact=impact,
                            mission=mission, outcome=outcome, reason=reason, decided_by=username))
        db.commit()
        return back(f"Saved: {outcome} for {cve}.")
