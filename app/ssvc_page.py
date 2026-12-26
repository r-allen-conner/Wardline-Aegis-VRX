"""SSVC calculator page. Nothing is saved yet."""
from fastapi import Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from app.services.ssvc import decide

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


def install_ssvc(app, sessions) -> None:
    @app.get("/ssvc", response_class=HTMLResponse)
    def ssvc_calculator(request: Request, exploitation: str = Query(""), automatable: str = Query(""),
                        impact: str = Query(""), mission: str = Query("")):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login")
        chosen = {"exploitation": exploitation, "automatable": automatable, "impact": impact, "mission": mission}
        fields = ""
        for name, label, question, options in QUESTIONS:
            choices = "".join(
                f'<option value="{v}"{" selected" if chosen[name] == v else ""}>{t}</option>' for v, t in options)
            fields += (f'<label>{label}</label><div class="hint">{question}</div>'
                       f'<select name="{name}" required><option value="">Choose...</option>{choices}</select>')
        result = ""
        try:
            outcome = decide(exploitation, automatable, impact, mission)
        except ValueError:
            pass
        else:
            tone, meaning = OUTCOMES[outcome]
            result = (f'<div class="card"><h3>Decision</h3><p><span class="badge {tone}" id="ssvc-outcome">{outcome}</span></p>'
                      f'<p>{meaning}</p></div>')
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>SSVC Calculator</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>.card {{ max-width:640px; margin:1.5rem auto; }} label {{ display:block; margin-top:1rem; font-weight:600; }}
.hint {{ opacity:.75; font-size:.85rem; margin:.15rem 0 .35rem; }} select {{ width:100%; }} button {{ margin-top:1.25rem; }}
#ssvc-outcome {{ font-size:1.4rem; padding:.4rem 1rem; }}</style></head>
<body>
{result}
<div class="card">
<h2>SSVC Calculator</h2>
<p>CISA decision tree. Answer all four questions. Nothing is saved yet.</p>
<form method="get" action="/ssvc">{fields}<div style="display:flex;justify-content:space-between;align-items:center;margin-top:1.25rem"><button style="margin:0">Get decision</button><a class="btn btn-secondary" href="/ssvc">Clear</a></div></form>
</div>
</body></html>"""
