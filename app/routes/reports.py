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
from app.shared import nav_active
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
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Weekly Scorecard · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            * {{ box-sizing:border-box; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            .brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
            .container {{ max-width:900px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
            .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin-bottom:1rem; }}
            .metric {{ font-size:2.2rem; font-weight:650; color:var(--accent); }}
            .label {{ color:var(--muted); font-size:0.9rem; margin-top:0.25rem; }}
            .export {{ margin-top:1.5rem; }}
            .export {{ display:flex; flex-wrap:wrap; gap:0.5rem; margin-top:1.75rem; }}
            .export a {{ display:inline-flex; align-items:center; padding:0.45rem 0.9rem; background:var(--accent); color:#fff; text-decoration:none; border-radius:6px; font-size:0.8rem; font-weight:600; white-space:nowrap; }}
            .export a:hover {{ opacity:0.92; }}
        </style>
    </head>
    <body>
        <header>
    <link rel="stylesheet" href="/static/aegis-theme.css">
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/" class="{nav_active("/", request.url.path)}">Dashboard</a>
                <a href="/cves" class="{nav_active("/cves", request.url.path)}">CVEs</a>
                <a href="/assets" class="{nav_active("/assets", request.url.path)}">Assets</a>
                <a href="/evidence" class="{nav_active("/evidence", request.url.path)}">Evidence</a>
                <a href="/assessments" class="{nav_active("/assessments", request.url.path)}">Assessments</a>
                <a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
                <a href="/exceptions" class="{nav_active("/exceptions", request.url.path)}">Exceptions</a>
                <a href="/import">Import</a>
                
                <a href="/ai/builder">AI Builder</a>
                <a href="/scorecard" class="{nav_active("/scorecard", request.url.path)}">Scorecard</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/scoreboard/auto">Auto Scoreboard</a>
                <a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
                <a href="/logout">Logout</a>
            </nav>
        </header>
        <div class="container">
            <h1>Weekly Scorecard</h1>
            <p class="label">Generated {data['generated']}</p>
            <div style="display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:1rem;">
                <div class="card"><div class="metric">{data['open_findings']}</div><div class="label">Open Findings</div></div>
                <div class="card"><div class="metric">{data['overdue']}</div><div class="label">Overdue</div></div>
                <div class="card"><div class="metric">{data['critical_high']}</div><div class="label">Critical / High</div></div>
                <div class="card"><div class="metric">{data['verified_closed']}</div><div class="label">Verified Closed</div></div>
                <div class="card"><div class="metric">{data['pending_exceptions']}</div><div class="label">Pending Exceptions</div></div>
                <div class="card"><div class="metric">{data['approved_exceptions']}</div><div class="label">Approved Exceptions</div></div>
                <div class="card"><div class="metric">{data['assessments_this_week']}</div><div class="label">Assessments (7d)</div></div>
            </div>
            <div class="export">
                <form method="get" action="/export/scorecard" style="display:flex; gap:0.5rem; align-items:center;">
                    <select name="format" style="padding:0.45rem 0.75rem; border-radius:6px; background:var(--surface); color:var(--text); border:1px solid var(--border);">
                        <option value="findings-csv">Findings (CSV)</option>
                        <option value="findings-xlsx">Findings (XLSX)</option>
                        <option value="findings-json">Findings (JSON)</option>
                        <option value="exceptions-csv">Exceptions (CSV)</option>
                        <option value="exceptions-xlsx">Exceptions (XLSX)</option>
                        <option value="exceptions-json">Exceptions (JSON)</option>
                        <option value="scorecard-pdf">Scorecard (PDF)</option>
                        <option value="scorecard-json">Scorecard (JSON)</option>
                        <option value="scorecard-csv">Scorecard Metrics (CSV)</option>
                    </select>
                    <button type="submit" style="padding:0.45rem 1rem; background:var(--accent); color:#fff; border:none; border-radius:6px; font-weight:600; cursor:pointer;">Export</button>
                </form>
            </div>
        </div>
    </body>
    </html>
    """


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
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>TimeScope · Wardline Aegis VRX</title>
        <style>
            :root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
            body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
            header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; }}
            .container {{ max-width:1100px; margin:0 auto; padding:2rem 1.5rem; }}
            table {{ border-collapse:collapse; width:100%; margin-top:0.5rem; font-size:0.9rem; }}
            th,td {{ border:1px solid var(--border); padding:0.6rem 0.8rem; }}
            th {{ background:var(--surface); color:var(--muted); font-size:0.8rem; }}
            .card {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.25rem; margin-bottom:1.5rem; }}
        </style>
    </head>
    <body>
        <header>
    <link rel="stylesheet" href="/static/aegis-theme.css">
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/" class="{nav_active("/", request.url.path)}">Dashboard</a>
                <a href="/cves" class="{nav_active("/cves", request.url.path)}">CVEs</a>
                <a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/justification">Justification</a>
                <a href="/timescope">TimeScope</a>
                <a href="/scoreboard/auto">Auto Scoreboard</a>
                <a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
                <a href="/logout">Logout</a>
            </nav>
        </header>
        <div class="container">
            <h1>TimeScope — Historical View</h1>
            <form method="get" action="/timescope" style="margin-bottom:1.5rem; display:flex; gap:0.75rem; align-items:end;">
                <div><label>Start (YYYY-MM-DD)</label><input name="start" value="{h(start)}" placeholder="2026-12-01"></div>
                <div><label>End (YYYY-MM-DD)</label><input name="end" value="{h(end)}" placeholder="2026-12-31"></div>
                <button type="submit">Filter</button>
                <a href="/timescope" style="color:var(--muted); margin-left:0.5rem;">Clear</a>
            </form>
            <div class="card">
                <h3>Recent Assessments</h3>
                <table>
                    <tr><th>When</th><th>CVE</th><th>Risk</th><th>Decision</th><th>Recommendation</th></tr>
                    {a_rows}
                </table>
            </div>
            <div class="card">
                <h3>Recent Findings</h3>
                <table>
                    <tr><th>Discovered</th><th>CVE</th><th>Severity</th><th>Status</th><th>Owner</th></tr>
                    {f_rows}
                </table>
            </div>
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a></p>
        </div>
    </body>
    </html>
    """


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
