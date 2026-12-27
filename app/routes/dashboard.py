"""Pages and actions: dashboard."""
from app.security import h, safe_link
from fastapi import APIRouter
from app.models import Assessment
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from app.models import Evidence
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from app.shared import KEV_FEEDS
from app.shared import NEWS_FEEDS
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from datetime import datetime
from app.database import get_db
from app.shared import get_rss_items
from app.shared import nav_active
from app.shared import require_auth
from app.services import ssvc_views

router = APIRouter()


@router.get("/", response_class=HTMLResponse)
def root(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cve_count = db.query(CVE).count()
    evidence_count = db.query(Evidence).count()
    assessment_count = db.query(Assessment).count()
    asset_count = db.query(Asset).count()

    briefing_items = get_rss_items(KEV_FEEDS, limit=5)
    briefing_html = "".join(
        f'''<div class="brief-item">
            <a href="{h(safe_link(i["link"]))}" target="_blank">{h(i["title"])}</a>
            <div class="brief-meta">{h(i["source"])} · {h(i["published"])}</div>
        </div>'''
        for i in briefing_items
    ) or '<div class="brief-item">No KEV items available</div>'

    rss = get_rss_items(NEWS_FEEDS, limit=8)
    rss_html = "".join(
        f'<div class="rss-item"><a href="{h(safe_link(i["link"]))}" target="_blank">{h(i["title"])}</a><div class="rss-meta">{h(i["source"])} · {h(i["published"])}</div></div>'
        for i in rss
    ) or "<p class='muted'>No news items available</p>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
    <link rel="stylesheet" href="/static/aegis-theme.css">
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            :root {{
                --bg: #0f1218;
                --surface: #1a1f2a;
                --surface-alt: #222836;
                --border: #2d3444;
                --text: #e8eaed;
                --muted: #9aa3b5;
                --accent: #4d8eff;
                --accent-hover: #3a7aed;
                --success: #2ea043;
                --error: #d73a49;
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, Ubuntu, sans-serif;
                background: var(--bg);
                color: var(--text);
                line-height: 1.5;
            }}
            header {{
                background: var(--surface);
                border-bottom: 1px solid var(--border);
                padding: 0.85rem 2rem;
                display: flex;
                align-items: center;
                justify-content: space-between;
                position: sticky;
                top: 0;
                z-index: 10;
            }}
            .brand h1 {{
                margin: 0;
                font-size: 1.25rem;
                font-weight: 650;
                letter-spacing: -0.02em;
            }}
            nav a.active {{ color: #4d8eff; font-weight: 600; border-bottom: 2px solid #4d8eff; padding-bottom: 0.1rem; }}
        nav a {{
                color: var(--muted);
                text-decoration: none;
                margin-left: 1.75rem;
                font-size: 0.92rem;
                font-weight: 500;
            }}
            nav a:hover {{ color: var(--text); }}
            .container {{
                max-width: 1200px;
                margin: 0 auto;
                padding: 2rem 1.5rem 4rem;
            }}
            h2 {{
                margin: 0 0 1.25rem;
                font-size: 1.35rem;
                font-weight: 600;
            }}
            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                gap: 1rem;
                margin: 1.5rem 0 2.5rem;
            }}
            .card {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1.5rem 1rem;
                text-align: center;
            }}
            .card h3 {{
                margin: 0;
                font-size: 2.1rem;
                font-weight: 700;
                color: var(--accent);
            }}
            .card p {{
                margin: 0.35rem 0 0;
                color: var(--muted);
                font-size: 0.9rem;
            }}
            .section {{
                margin-top: 2.75rem;
            }}
            .section h2 {{
                margin-bottom: 1rem;
                font-size: 1.15rem;
            }}
            .briefing, .rss-item {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 0.5rem 1rem;
            }}
            .brief-item, .rss-item {{
                padding: 0.85rem 0;
                border-bottom: 1px solid var(--border);
            }}
            .brief-item:last-child, .rss-item:last-child {{ border-bottom: none; }}
            .brief-item a, .rss-item a {{
                color: var(--text);
                text-decoration: none;
                font-weight: 500;
                display: block;
            }}
            .brief-item a:hover, .rss-item a:hover {{ color: var(--accent); }}
            .brief-meta, .rss-meta {{
                color: var(--muted);
                font-size: 0.8rem;
                margin-top: 0.2rem;
            }}
            .threat-links {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
                gap: 0.75rem;
            }}
            .threat-link {{
                display: block;
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1rem;
                text-align: center;
                text-decoration: none;
                color: var(--text);
                font-weight: 500;
                font-size: 0.9rem;
                transition: all 0.15s;
            }}
            .threat-link:hover {{
                border-color: var(--accent);
                color: var(--accent);
                background: var(--surface-alt);
            }}
            .muted {{ color: var(--muted); }}
            .alert {{
                padding: 0.85rem 1.1rem;
                border-radius: 8px;
                margin: 1rem 0 1.5rem;
                font-size: 0.92rem;
            }}
            .alert-success {{
                background: rgba(46, 160, 67, 0.12);
                border: 1px solid rgba(46, 160, 67, 0.4);
                color: #7ee787;
            }}
            .alert-error {{
                background: rgba(215, 58, 73, 0.12);
                border: 1px solid rgba(215, 58, 73, 0.4);
                color: #ff7b72;
            }}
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
            <h2>Dashboard</h2>
            <p style="color:var(--muted);font-size:0.85rem;margin-bottom:1rem;">Last updated: {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")}</p>
            <div class="cards">
                <div class="card"><h3>{cve_count}</h3><p>CVEs Tracked</p></div>
                <div class="card"><h3>{asset_count}</h3><p>Assets</p></div>
                <div class="card"><h3>{evidence_count}</h3><p>Evidence Notes</p></div>
                <div class="card"><h3>{assessment_count}</h3><p>Assessments</p></div>
            </div>
            {ssvc_views.dashboard_cards(db)}

            <div class="section">
                <h2>Morning Briefing <span class="muted" style="font-weight:normal;font-size:0.85rem;">(Known Exploited — CISA KEV)</span></h2>
                <div class="briefing">
                    {briefing_html}
                </div>
            </div>

            <div class="section">
                <h2>Latest Vulnerability Intelligence <span class="muted" style="font-weight:normal;font-size:0.85rem;">(News &amp; Trending)</span></h2>
                {rss_html}
            </div>

            <div class="section">
                <h2>Threat Intelligence Sources</h2>
                <div class="threat-links">
                    <a class="threat-link" href="https://nvd.nist.gov/" target="_blank">NVD</a>
                    <a class="threat-link" href="https://www.cve.org/" target="_blank">CVE.org</a>
                    <a class="threat-link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank">CISA KEV</a>
                    <a class="threat-link" href="https://otx.alienvault.com/" target="_blank">AlienVault OTX</a>
                    <a class="threat-link" href="https://threatmap.checkpoint.com/" target="_blank">Check Point Map</a>
                    <a class="threat-link" href="https://www.ransomware.live/" target="_blank">Ransomware.live</a>
                    <a class="threat-link" href="https://urlhaus.abuse.ch/" target="_blank">abuse.ch</a>
                </div>
            </div>
        </div>
    </body>
    </html>
    """


@router.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
