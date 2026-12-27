"""Pages and actions: ai."""
from app.security import h
from fastapi import APIRouter
from app.models import CVE
from fastapi import Depends
from app.models import Finding
from fastapi import Form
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

router = APIRouter()


@router.get("/ai/writeup/{finding_id}", response_class=HTMLResponse)
def ai_writeup(request: Request, finding_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        return HTMLResponse("<h2>Finding not found</h2><a href='/findings'>Back</a>")
    provider = get_ai_provider()
    prompt = f"""Write a concise technical risk justification for the following finding:
CVE: {f.cve_id}
Severity: {f.severity or 'Unknown'}
Priority: {getattr(f, 'priority_info', {}).get('priority_score', 'N/A') if hasattr(f, 'priority_info') else 'N/A'}
Status: {f.status or 'Open'}
Owner: {f.owner or 'Unassigned'}
Due: {f.due_date.strftime('%Y-%m-%d') if f.due_date else 'None'}
Asset: {f.asset.hostname if f.asset else 'None'}
Notes: {f.notes or 'None'}

Provide:
1. Risk summary (2-3 sentences)
2. Recommended action and timeline
3. Compensating controls (if any)
Keep it professional and suitable for a ticket or leadership brief."""
    result = provider.generate(prompt, system="You are a senior vulnerability management analyst. Be concise and factual.")
    return f"""
    <!DOCTYPE html>
    <html><head><title>AI Write-up</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>AI Risk Justification — {h(f.cve_id)}</h2>
            <div class="result">{h(result or "No response from the AI provider. Check AI Settings and try again.")}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <p><a href="/findings" style="color:#4d8eff;">Back to Findings</a></p>
        </div>
    </body></html>
    """


@router.get("/ai/exploitability/{cve_id}", response_class=HTMLResponse)
def ai_exploitability(request: Request, cve_id: str, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve = db.query(CVE).filter(CVE.cve_id == cve_id.upper()).first()
    if not cve:
        return HTMLResponse("<h2>CVE not found</h2><a href='/cves'>Back</a>")
    provider = get_ai_provider()
    prompt = f"""Assess the realistic exploitability of {cve.cve_id}.
Description: {cve.description or 'No description available'}
CVSS: {cve.cvss_score or 'Unknown'}
Severity: {cve.severity or 'Unknown'}
KEV: {'Yes' if cve.kev else 'No'}
EPSS: {cve.epss or 'Unknown'}

Provide:
1. Realistic exploitability rating (Likely / Possible / Unlikely)
2. 2-3 sentence justification
3. Recommended immediate action
Keep the response concise and professional."""
    result = provider.generate(prompt, system="You are a senior vulnerability researcher. Be factual and concise.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>Exploitability Assessment</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
    </style></head>
    <body>
        <div class="card">
            <h2>AI Exploitability Assessment — {h(cve.cve_id)}</h2>
            <p>CVSS: {h(cve.cvss_score or '-')} · Severity: {h(cve.severity or '-')} · KEV: {'Yes' if cve.kev else 'No'} · EPSS: {h(cve.epss or '-')}</p>
            <div class="result">{h(result or "No response from the AI provider. Check AI Settings and try again.")}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <p><a href="/cves" style="color:#4d8eff;">Back to CVEs</a> · <a href="/findings" style="color:#4d8eff;">Findings</a></p>
        </div>
    </body></html>
    """


@router.get("/ai/builder", response_class=HTMLResponse)
def ai_builder(request: Request):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    return """
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Dashboard Builder</title>
    <style>
        body { font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }
        .card { background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }
        textarea { width:100%; padding:0.6rem; border-radius:6px; background:#111; color:#e8eaed; border:1px solid #2d3444; }
        button { margin-top:0.75rem; padding:0.6rem 1.2rem; background:#4d8eff; color:#fff; border:none; border-radius:6px; font-weight:600; }
        .result { margin-top:1.5rem; background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; }
    </style></head>
    <body>
        <div class="card">
            <h2>AI Dashboard & Executive Document Builder</h2>
            <p style="color:#9aa3b5;">Describe the dashboard or executive document you need. The configured AI provider will generate it.</p>
            <form method="post" action="/ai/builder">
                <textarea name="prompt" rows="5" placeholder="Example: Create a one-page executive summary of open Critical and High findings, including overdue items and recommended actions."></textarea>
                <button type="submit">Generate</button>
            </form>
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a> · <a href="/settings/ai" style="color:#4d8eff;">AI Settings</a></p>
        </div>
    </body></html>
    """


@router.post("/ai/builder", response_class=HTMLResponse)
def ai_builder_generate(request: Request, prompt: str = Form(...)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if not prompt.strip():
        return RedirectResponse("/ai/builder?error=Prompt+required", status_code=303)
    provider = get_ai_provider()
    system = "You are a senior cybersecurity executive assistant for Wardline Aegis VRX. Produce clear, professional, concise output suitable for C-suite or leadership meetings. Use plain text or simple markdown."
    result = provider.generate(prompt, system=system)
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Result</title>
    <style>
        body {{ font-family:system-ui; background:#0f1218; color:#e8eaed; padding:2rem; }}
        .card {{ background:#1a1f2a; border:1px solid #2d3444; border-radius:10px; padding:1.5rem; max-width:800px; }}
        .result {{ background:#111; padding:1rem; border-radius:6px; white-space:pre-wrap; margin-top:1rem; }}
        button {{ padding:0.5rem 1rem; background:#4d8eff; color:#fff; border:none; border-radius:6px; }}
    </style></head>
    <body>
        <div class="card">
            <h2>Generated Document</h2>
            <div class="result">{h(result or "No response from the AI provider. Check AI Settings and try again.")}</div>
            {"<p style='color:#ff7b72;'>Full AI write-ups are not configured yet. This is a Phase 1 placeholder. Connect an AI provider in Settings to enable this feature.</p>" if result and result.startswith("[") else ""}
            <form method="post" action="/ai/builder/download">
                <input type="hidden" name="content" value="{h(result)}">
                <button type="submit">Download as .txt</button>
            </form>
            <p><a href="/ai/builder" style="color:#4d8eff;">Generate another</a> · <a href="/" style="color:#4d8eff;">Dashboard</a></p>
        </div>
    </body></html>
    """


@router.post("/ai/builder/download")
def ai_builder_download(content: str = Form(...)):
    from fastapi.responses import Response
    return Response(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": "attachment; filename=executive_document.txt"}
    )


@router.get("/ai/test", response_class=HTMLResponse)
def ai_test(request: Request):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    provider = get_ai_provider()
    available = provider.is_available()
    sample = ""
    if available:
        sample = provider.generate("Reply with exactly: Wardline Aegis VRX AI is online.")
    return f"""
    <!DOCTYPE html>
    <html><head>
    <link rel="stylesheet" href="/static/aegis-theme.css"><title>AI Test</title>
    <style>body{{font-family:system-ui;background:#0f1218;color:#e8eaed;padding:2rem;}}
    .card{{background:#1a1f2a;border:1px solid #2d3444;border-radius:10px;padding:1.5rem;max-width:700px;}}
    pre{{white-space:pre-wrap;background:#111;padding:1rem;border-radius:6px;}}</style></head>
    <body>
        <div class="card">
            <h2>AI Provider Test</h2>
            <p><strong>Provider:</strong> {h(provider.name())}</p>
            <p><strong>Available:</strong> {"Yes" if available else "No"}</p>
            <h3>Sample response</h3>
            <pre>{h(sample or "Provider not reachable. Check AI Settings and try again.")}</pre>
            {"<p style='color:#ff7b72;'>Error: the provider returned an error. Verify the model name, API key, and base URL in AI Settings.</p>" if sample and sample.startswith("[") else ""}
            <p><a href="/" style="color:#4d8eff;">Back to Dashboard</a></p>
        </div>
    </body></html>
    """


@router.get("/justification", response_class=HTMLResponse)
def justification_page(
    request: Request,
    cve_id: str = Query(""),
    rationale: str = Query(""),
    compensating_controls: str = Query(""),
    severity: str = Query("High"),
    asset_criticality: str = Query("Medium"),
    db: Session = Depends(get_db)
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<link rel="stylesheet" href="/static/aegis-theme.css">
<meta charset="UTF-8">
<title>Justification - Wardline Aegis VRX</title>
<style>
:root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
.brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
.container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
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
<a href="/assets" class="{nav_active("/assets", request.url.path)}">Assets</a>
<a href="/evidence" class="{nav_active("/evidence", request.url.path)}">Evidence</a>
<a href="/assessments" class="{nav_active("/assessments", request.url.path)}">Assessments</a>
<a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
<a href="/exceptions" class="{nav_active("/exceptions", request.url.path)}">Exceptions</a>
<a href="/import">Import</a>
<a href="/ai/builder">AI Builder</a>
<a href="/scorecard" class="{nav_active("/scorecard", request.url.path)}">Scorecard</a>
<a href="/justification" class="{nav_active("/justification", request.url.path)}">Justification</a>
<a href="/timescope">TimeScope</a>
<a href="/scoreboard/auto">Auto Scoreboard</a>
<a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
<a href="/logout">Logout</a>
</nav>
</header>
<div class="container">
<div class="container">
<h1>Risk Justification</h1>
<p style="color:var(--muted);">Generate a residual-risk statement for an exception.</p>
<form method="post" action="/justification/generate">
<label>CVE ID</label>
<input name="cve_id" placeholder="CVE-YYYY-NNNN" required>
<label>Rationale</label>
<textarea name="rationale" rows="4" placeholder="Why is the exception needed?" required>{h(rationale)}</textarea>
<label>Compensating Controls</label>
<textarea name="compensating_controls" rows="3" placeholder="WAF, segmentation, monitoring, etc.">{h(compensating_controls)}</textarea>
<label>Severity</label>
<select name="severity">
<option>Critical</option><option selected>High</option><option>Medium</option><option>Low</option>
</select>
<label>Asset Criticality</label>
<select name="asset_criticality">
<option>Critical</option><option>High</option><option selected>Medium</option><option>Low</option>
</select>
<button type="submit">Generate Justification</button>
</form>
</div></body></html>"""


@router.post("/justification/generate", response_class=HTMLResponse)
def justification_generate(
    request: Request,
    cve_id: str = Form(...),
    rationale: str = Form(...),
    compensating_controls: str = Form(""),
    severity: str = Form("High"),
    asset_criticality: str = Form("Medium"),
):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    from app.services.ai import generate_risk_justification
    result = generate_risk_justification(
        cve_id=cve_id,
        rationale=rationale,
        compensating_controls=compensating_controls,
        severity=severity,
        asset_criticality=asset_criticality,
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<link rel="stylesheet" href="/static/aegis-theme.css">
<meta charset="UTF-8">
<title>Justification - Wardline Aegis VRX</title>
<style>
:root {{ --bg:#0f1218; --surface:#1a1f2a; --border:#2d3444; --text:#e8eaed; --muted:#9aa3b5; --accent:#4d8eff; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }}
header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.85rem 2rem; display:flex; justify-content:space-between; }}
.brand h1 {{ margin:0; font-size:1.25rem; font-weight:650; }}
nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
nav a {{ color:var(--muted); text-decoration:none; margin-left:1.75rem; font-size:0.92rem; }}
.container {{ max-width:1200px; margin:0 auto; padding:2rem 1.5rem 4rem; }}
form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.5rem; margin:1.5rem 0; max-width:720px; }}
input,textarea,select {{ width:100%; padding:0.7rem 0.9rem; margin:0.4rem 0 0.8rem; background:#12161e; border:1px solid var(--border); border-radius:8px; color:var(--text); }}
button {{ padding:0.7rem 1.4rem; background:var(--accent); color:#fff; border:none; border-radius:8px; font-weight:600; cursor:pointer; }}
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
<a href="/assets" class="{nav_active("/assets", request.url.path)}">Assets</a>
<a href="/evidence" class="{nav_active("/evidence", request.url.path)}">Evidence</a>
<a href="/assessments" class="{nav_active("/assessments", request.url.path)}">Assessments</a>
<a href="/findings" class="{nav_active("/findings", request.url.path)}">Findings</a>
<a href="/exceptions" class="{nav_active("/exceptions", request.url.path)}">Exceptions</a>
<a href="/import">Import</a>
<a href="/ai/builder">AI Builder</a>
<a href="/scorecard" class="{nav_active("/scorecard", request.url.path)}">Scorecard</a>
<a href="/justification" class="{nav_active("/justification", request.url.path)}">Justification</a>
<a href="/timescope">TimeScope</a>
<a href="/scoreboard/auto">Auto Scoreboard</a>
<a href="/settings" class="{nav_active("/settings", request.url.path)}">Settings</a>
<a href="/logout">Logout</a>
</nav>
</header>
<div class="container">
<div class="container">
<h1>Risk Justification</h1>
<div class="card">
<h3>{h(cve_id)}</h3>
<pre style="white-space:pre-wrap;">{h(result)}</pre>
</div>
<p><a href="/justification">Generate another</a> - <a href="/exceptions">View Exceptions</a></p>
</div></body></html>"""
