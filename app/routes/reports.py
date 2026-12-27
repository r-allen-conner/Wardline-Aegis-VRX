"""Pages and actions: reports."""
from app.security import h
from fastapi import APIRouter
from app.models import Assessment
from fastapi import Depends
from app.models import Finding
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.services.ai import get_ai_provider
from app.database import get_db
from app.templating import templates
from app.shared import require_auth
from app.services.scorecard import weekly_scorecard

router = APIRouter()


@router.get("/scorecard", response_class=HTMLResponse)
def scorecard_page(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    data = weekly_scorecard(db)
    return templates.TemplateResponse(request, "scorecard.html", {
        "generated": data['generated'],
        "open_findings": data['open_findings'],
        "overdue": data['overdue'],
        "critical_high": data['critical_high'],
        "verified_closed": data['verified_closed'],
        "pending_exceptions": data['pending_exceptions'],
        "approved_exceptions": data['approved_exceptions'],
        "assessments_this_week": data['assessments_this_week'],
    })


@router.get("/timescope", response_class=HTMLResponse)
def timescope_page(request: Request, start: str = Query(""), end: str = Query(""), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from datetime import datetime
    q_a = db.query(Assessment)
    q_f = db.query(Finding)
    if start:
        try:
            start_dt = datetime.fromisoformat(start)
            q_a = q_a.filter(Assessment.created_at >= start_dt)
            q_f = q_f.filter(Finding.discovered_at >= start_dt)
        except Exception:
            pass
    if end:
        try:
            end_dt = datetime.fromisoformat(end)
            q_a = q_a.filter(Assessment.created_at <= end_dt)
            q_f = q_f.filter(Finding.discovered_at <= end_dt)
        except Exception:
            pass
    assessments = q_a.order_by(Assessment.created_at.desc()).limit(50).all()
    findings = q_f.order_by(Finding.discovered_at.desc()).limit(50).all()
    a_rows = "".join(
        f'<tr><td>{a.created_at.strftime("%Y-%m-%d %H:%M") if a.created_at else "-"}</td>'
        f'<td><a href="/ai/exploitability/{h(a.cve_id)}" style="color:var(--accent);">{h(a.cve_id)}</a></td>'
        f'<td>{h(a.risk_rating or "-")}</td><td>{h(a.decision or "-")}</td><td>{h((a.recommendation or "")[:80])}</td></tr>'
        for a in assessments
    ) or "<tr><td colspan='5' class='muted' style='text-align:center;padding:1.5rem;'>No assessments in this date range.</td></tr>"
    f_rows = "".join(
        f'<tr><td>{f.discovered_at.strftime("%Y-%m-%d") if f.discovered_at else "-"}</td>'
        f'<td><a href="/ai/exploitability/{h(f.cve_id)}" style="color:var(--accent);">{h(f.cve_id)}</a></td>'
        f'<td>{h(f.severity or "-")}</td><td>{h(f.status or "-")}</td><td>{h(f.owner or "-")}</td></tr>'
        for f in findings
    ) or "<tr><td colspan='5' class='muted' style='text-align:center;padding:1.5rem;'>No findings in this date range.</td></tr>"
    return templates.TemplateResponse(request, "timescope.html", {
        "start": h(start),
        "end": h(end),
        "a_rows": a_rows,
        "f_rows": f_rows,
    })


@router.get("/scoreboard/auto", response_class=HTMLResponse)
def auto_scoreboard(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    data = weekly_scorecard(db)
    provider = get_ai_provider()
    kev_text = "\n".join([f"- {k['cve']}: {k['name']} (added {k['date']})" for k in data.get("kev_newest", [])]) or "None"
    prompt = f"""Generate a concise executive scorecard summary using these metrics:
Open Findings: {data['open_findings']}
Overdue: {data['overdue']}
Critical/High: {data['critical_high']}
Verified Closed: {data['verified_closed']}
Pending Exceptions: {data['pending_exceptions']}
Approved Exceptions: {data['approved_exceptions']}
Assessments (7d): {data['assessments_this_week']}
SLA Attainment: {data['sla_attainment']}%
Newest CISA KEV entries:
{kev_text}
Generated: {data['generated']}

Write 4-6 short bullet points suitable for a leadership email or dashboard card."""
    summary = provider.generate(prompt, system="You are a cybersecurity executive assistant. Be concise and professional.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>Automated Scoreboard</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .metric {{ display:inline-block; margin:0.5rem 1rem 0.5rem 0; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>Automated Weekly Scoreboard</h2>
            <p>Generated {data['generated']}</p>
            <div>
                <span class="metric"><strong>{data['open_findings']}</strong> Open</span>
                <span class="metric"><strong>{data['overdue']}</strong> Overdue</span>
                <span class="metric"><strong>{data['critical_high']}</strong> Critical/High</span>
                <span class="metric"><strong>{data['verified_closed']}</strong> Verified</span>
                <span class="metric"><strong>{data['sla_attainment']}%</strong> SLA Attainment</span>
            </div>
            <h3>Newest CISA KEV</h3>
            <ul>
                {"".join([f'<li><a href="https://nvd.nist.gov/vuln/detail/{h(k["cve"])}" target="_blank" style="color:#4d8eff;">{h(k["cve"])}</a> — {h(k["name"])} ({h(k["date"])})</li>' for k in data.get("kev_newest", [])]) or "<li>None available</li>"}
            </ul>
            <h3>AI Executive Summary</h3>
            <div class="result">{h(summary)}</div>
            <p><a href="/scorecard" style="color:#4d8eff;">Full Scorecard</a> · <a href="/" style="color:#4d8eff;">Dashboard</a></p>
        </div>
    </body></html>
    """
