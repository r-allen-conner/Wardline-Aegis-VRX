from fastapi import FastAPI, Depends, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from app.database import get_db, engine, Base
from app.models import CVE, Evidence, Assessment
import os
import feedparser

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)

os.makedirs("data", exist_ok=True)
Base.metadata.create_all(bind=engine)

KEV_FEEDS = [
    ("CISA KEV", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

NEWS_FEEDS = [
    ("Bleeping Computer", "https://www.bleepingcomputer.com/feed/"),
]

def get_rss_items(feeds, limit=8):
    items = []
    for name, url in feeds:
        try:
            feed = feedparser.parse(url)
            for entry in feed.entries[:6]:
                items.append({
                    "source": name,
                    "title": entry.get("title", "No title"),
                    "link": entry.get("link", "#"),
                    "published": entry.get("published", ""),
                })
        except Exception:
            continue
    return items[:limit]

@app.get("/", response_class=HTMLResponse)
def root(db: Session = Depends(get_db)):
    cve_count = db.query(CVE).count()
    evidence_count = db.query(Evidence).count()
    assessment_count = db.query(Assessment).count()

    briefing_items = get_rss_items(KEV_FEEDS, limit=5)
    briefing_html = "".join(
        f'<li><a href="{i["link"]}" target="_blank">{i["title"]}</a> <span class="brief-source">({i["source"]})</span></li>'
        for i in briefing_items
    ) or "<li>No KEV items available</li>"

    rss = get_rss_items(NEWS_FEEDS, limit=8)
    rss_html = "".join(
        f'<div class="rss-item"><a href="{i["link"]}" target="_blank">{i["title"]}</a><div class="rss-meta">{i["source"]} · {i["published"][:16]}</div></div>'
        for i in rss
    ) or "<p>No news items available</p>"

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            :root {{
                --bg: #0b0e14;
                --surface: #151922;
                --border: #2a2f3a;
                --text: #e6e6e6;
                --muted: #8b93a7;
                --accent: #5b9dff;
                --accent-hover: #7ab0ff;
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: system-ui, -apple-system, sans-serif;
                background: var(--bg);
                color: var(--text);
                line-height: 1.5;
            }}
            header {{
                background: var(--surface);
                border-bottom: 1px solid var(--border);
                padding: 0.9rem 2rem;
                display: flex;
                align-items: center;
                justify-content: space-between;
            }}
            .brand h1 {{ margin: 0; font-size: 1.3rem; letter-spacing: 0.4px; }}
            .brand p {{ margin: 0.1rem 0 0; color: var(--muted); font-size: 0.8rem; }}
            nav a {{
                color: var(--text);
                text-decoration: none;
                margin-left: 1.5rem;
                font-size: 0.95rem;
            }}
            nav a:hover {{ color: var(--accent); }}
            .container {{ max-width: 1100px; margin: 0 auto; padding: 2rem; }}
            .cards {{
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
                gap: 1rem;
                margin: 1.5rem 0 2.5rem;
            }}
            .card {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1.4rem;
                text-align: center;
            }}
            .card h3 {{ margin: 0; font-size: 2.2rem; color: var(--accent); }}
            .card p {{ margin: 0.4rem 0 0; color: var(--muted); font-size: 0.9rem; }}
            .section {{ margin-top: 2.5rem; }}
            .section h2 {{ margin-bottom: 1rem; font-size: 1.25rem; }}
            .rss-item {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 8px;
                padding: 0.9rem 1.1rem;
                margin-bottom: 0.6rem;
            }}
            .rss-item a {{ color: var(--text); text-decoration: none; font-weight: 500; }}
            .rss-item a:hover {{ color: var(--accent); }}
            .rss-meta {{ color: var(--muted); font-size: 0.8rem; margin-top: 0.25rem; }}
            .threat-links {{
                display: flex;
                gap: 1rem;
                flex-wrap: wrap;
            }}
            .threat-link {{
                display: inline-block;
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1rem 1.4rem;
                text-decoration: none;
                color: var(--text);
                font-weight: 500;
                flex: 1;
                min-width: 140px;
                text-align: center;
            }}
            .threat-link:hover {{
                border-color: var(--accent);
                color: var(--accent);
            }}
            .briefing {{
                background: var(--surface);
                border: 1px solid var(--border);
                border-radius: 10px;
                padding: 1.2rem 1.4rem;
            }}
            .briefing ul {{
                margin: 0.5rem 0 0;
                padding-left: 1.2rem;
            }}
            .briefing li {{
                margin-bottom: 0.5rem;
            }}
            .briefing a {{
                color: var(--text);
                text-decoration: none;
            }}
            .briefing a:hover {{
                color: var(--accent);
            }}
            .brief-source {{
                color: var(--muted);
                font-size: 0.85rem;
            }}
            form {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.2rem; margin: 1.5rem 0; }}
            input, textarea, select {{
                width: 100%;
                max-width: 520px;
                padding: 0.6rem 0.8rem;
                margin: 0.4rem 0;
                background: #0f1219;
                border: 1px solid var(--border);
                border-radius: 6px;
                color: var(--text);
            }}
            button {{
                padding: 0.6rem 1.2rem;
                background: var(--accent);
                color: #000;
                border: none;
                border-radius: 6px;
                font-weight: 600;
                cursor: pointer;
            }}
            button:hover {{ background: var(--accent-hover); }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
            th, td {{ border: 1px solid var(--border); padding: 0.7rem; text-align: left; }}
            th {{ background: var(--surface); }}
            .cve-link {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
            .cve-link:hover {{ text-decoration: underline; }}
        </style>
    </head>
    <body>
        <header>
            <div class="brand">
                <h1>WARDLINE AEGIS VRX</h1>
                <p>Vulnerability Research eXchange</p>
            </div>
            <nav>
                <a href="/">Dashboard</a>
                <a href="/cves">CVEs</a>
                <a href="/evidence">Evidence</a>
                <a href="/assessments">Assessments</a>
                <a href="/docs">API Docs</a>
            </nav>
        </header>
        <div class="container">
            <h2>Dashboard</h2>
            <div class="cards">
                <div class="card"><h3>{cve_count}</h3><p>CVEs Tracked</p></div>
                <div class="card"><h3>{evidence_count}</h3><p>Evidence Notes</p></div>
                <div class="card"><h3>{assessment_count}</h3><p>Assessments</p></div>
            </div>

            <div class="section">
                <h2>Morning Briefing <span style="color:var(--muted);font-size:0.85rem;font-weight:normal;">(Known Exploited — CISA KEV)</span></h2>
                <div class="briefing">
                    <ul>
                        {briefing_html}
                    </ul>
                </div>
            </div>

            <div class="section">
                <h2>Latest Vulnerability Intelligence <span style="color:var(--muted);font-size:0.85rem;font-weight:normal;">(News &amp; Trending)</span></h2>
                {rss_html}
            </div>

            <div class="section">
                <h2>Threat Intelligence Sources</h2>
                <div class="threat-links">
                    <a class="threat-link" href="https://nvd.nist.gov/" target="_blank" rel="noopener">NVD</a>
                    <a class="threat-link" href="https://www.cve.org/" target="_blank" rel="noopener">CVE.org</a>
                    <a class="threat-link" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener">CISA KEV</a>
                    <a class="threat-link" href="https://otx.alienvault.com/" target="_blank" rel="noopener">AlienVault OTX</a>
                    <a class="threat-link" href="https://threatmap.checkpoint.com/" target="_blank" rel="noopener">Check Point Map</a>
                    <a class="threat-link" href="https://www.ransomware.live/" target="_blank" rel="noopener">Ransomware.live</a>
                    <a class="threat-link" href="https://urlhaus.abuse.ch/" target="_blank" rel="noopener">abuse.ch</a>
                </div>
            </div>
        </div>
    </body>
    </html>
    """

@app.get("/cves", response_class=HTMLResponse)
def cves_list(db: Session = Depends(get_db)):
    cves = db.query(CVE).order_by(CVE.created_at.desc()).limit(100).all()
    rows = "".join(
        f'<tr><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{c.cve_id}" target="_blank">{c.cve_id}</a></td><td>{(c.description or "")[:160]}</td><td>{c.created_at}</td></tr>'
        for c in cves
    ) or "<tr><td colspan='3'>No CVEs tracked yet</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html><head><title>CVEs · Wardline Aegis VRX</title>
    <style>
        :root {{ --bg:#0b0e14; --surface:#151922; --border:#2a2f3a; --text:#e6e6e6; --muted:#8b93a7; --accent:#5b9dff; }}
        body {{ margin:0; font-family:system-ui,sans-serif; background:var(--bg); color:var(--text); }}
        header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.9rem 2rem; display:flex; align-items:center; justify-content:space-between; }}
        .brand h1 {{ margin:0; font-size:1.3rem; }}
        nav a {{ color:var(--text); text-decoration:none; margin-left:1.5rem; }}
        nav a:hover {{ color:var(--accent); }}
        .container {{ max-width:1100px; margin:0 auto; padding:2rem; }}
        table {{ border-collapse:collapse; width:100%; margin-top:1rem; }}
        th, td {{ border:1px solid var(--border); padding:0.7rem; }}
        th {{ background:var(--surface); }}
        .cve-link {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
        .cve-link:hover {{ text-decoration: underline; }}
    </style></head>
    <body>
        <header>
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/">Dashboard</a>
                <a href="/cves">CVEs</a>
                <a href="/evidence">Evidence</a>
                <a href="/assessments">Assessments</a>
                <a href="/docs">API Docs</a>
            </nav>
        </header>
        <div class="container">
            <h1>Tracked CVEs</h1>
            <table>
                <tr><th>CVE ID</th><th>Description</th><th>Added</th></tr>
                {rows}
            </table>
        </div>
    </body></html>
    """

@app.get("/evidence", response_class=HTMLResponse)
def evidence_list(db: Session = Depends(get_db)):
    notes = db.query(Evidence).order_by(Evidence.created_at.desc()).limit(50).all()
    rows = "".join(
        f'<tr><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{n.cve_id}" target="_blank">{n.cve_id}</a></td><td>{n.note[:140]}</td><td>{n.created_by or "-"}</td><td>{n.created_at}</td></tr>'
        for n in notes
    ) or "<tr><td colspan='4'>No evidence yet</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html><head><title>Evidence · Wardline Aegis VRX</title>
    <style>
        :root {{ --bg:#0b0e14; --surface:#151922; --border:#2a2f3a; --text:#e6e6e6; --muted:#8b93a7; --accent:#5b9dff; }}
        body {{ margin:0; font-family:system-ui,sans-serif; background:var(--bg); color:var(--text); }}
        header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.9rem 2rem; display:flex; align-items:center; justify-content:space-between; }}
        .brand h1 {{ margin:0; font-size:1.3rem; }}
        nav a {{ color:var(--text); text-decoration:none; margin-left:1.5rem; }}
        nav a:hover {{ color:var(--accent); }}
        .container {{ max-width:1100px; margin:0 auto; padding:2rem; }}
        form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.2rem; margin:1.5rem 0; }}
        input, textarea {{ width:100%; max-width:520px; padding:0.6rem 0.8rem; margin:0.4rem 0; background:#0f1219; border:1px solid var(--border); border-radius:6px; color:var(--text); }}
        button {{ padding:0.6rem 1.2rem; background:var(--accent); color:#000; border:none; border-radius:6px; font-weight:600; cursor:pointer; }}
        table {{ border-collapse:collapse; width:100%; margin-top:1rem; }}
        th, td {{ border:1px solid var(--border); padding:0.7rem; }}
        th {{ background:var(--surface); }}
        .cve-link {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
        .cve-link:hover {{ text-decoration: underline; }}
    </style></head>
    <body>
        <header>
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/">Dashboard</a>
                <a href="/cves">CVEs</a>
                <a href="/evidence">Evidence</a>
                <a href="/assessments">Assessments</a>
                <a href="/docs">API Docs</a>
            </nav>
        </header>
        <div class="container">
            <h1>Evidence Notes</h1>
            <form method="post" action="/evidence">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required><br>
                <textarea name="note" rows="4" placeholder="Evidence note" required></textarea><br>
                <input name="created_by" placeholder="Your name" required><br>
                <button type="submit">Add Evidence</button>
            </form>
            <table>
                <tr><th>CVE</th><th>Note</th><th>By</th><th>When</th></tr>
                {rows}
            </table>
        </div>
    </body></html>
    """

@app.post("/evidence")
def evidence_create(
    cve_id: str = Form(...),
    note: str = Form(...),
    created_by: str = Form(...),
    db: Session = Depends(get_db),
):
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        raise HTTPException(400, "CVE ID must start with CVE-")
    if not db.query(CVE).filter(CVE.cve_id == cve_id).first():
        db.add(CVE(cve_id=cve_id, description="Auto-created from evidence"))
    db.add(Evidence(cve_id=cve_id, note=note, created_by=created_by))
    db.commit()
    return RedirectResponse("/evidence", status_code=303)

@app.get("/assessments", response_class=HTMLResponse)
def assessments_list(db: Session = Depends(get_db)):
    items = db.query(Assessment).order_by(Assessment.created_at.desc()).limit(50).all()
    rows = "".join(
        f'<tr><td><a class="cve-link" href="https://nvd.nist.gov/vuln/detail/{a.cve_id}" target="_blank">{a.cve_id}</a></td><td>{a.risk_rating}</td><td>{a.recommendation[:120]}</td><td>{a.exploitability or "-"}</td><td>{a.created_by or "-"}</td><td>{a.created_at}</td></tr>'
        for a in items
    ) or "<tr><td colspan='6'>No assessments yet</td></tr>"
    return f"""
    <!DOCTYPE html>
    <html><head><title>Assessments · Wardline Aegis VRX</title>
    <style>
        :root {{ --bg:#0b0e14; --surface:#151922; --border:#2a2f3a; --text:#e6e6e6; --muted:#8b93a7; --accent:#5b9dff; }}
        body {{ margin:0; font-family:system-ui,sans-serif; background:var(--bg); color:var(--text); }}
        header {{ background:var(--surface); border-bottom:1px solid var(--border); padding:0.9rem 2rem; display:flex; align-items:center; justify-content:space-between; }}
        .brand h1 {{ margin:0; font-size:1.3rem; }}
        nav a {{ color:var(--text); text-decoration:none; margin-left:1.5rem; }}
        nav a:hover {{ color:var(--accent); }}
        .container {{ max-width:1100px; margin:0 auto; padding:2rem; }}
        form {{ background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.2rem; margin:1.5rem 0; }}
        input, textarea, select {{ width:100%; max-width:520px; padding:0.6rem 0.8rem; margin:0.4rem 0; background:#0f1219; border:1px solid var(--border); border-radius:6px; color:var(--text); }}
        button {{ padding:0.6rem 1.2rem; background:var(--accent); color:#000; border:none; border-radius:6px; font-weight:600; cursor:pointer; }}
        table {{ border-collapse:collapse; width:100%; margin-top:1rem; }}
        th, td {{ border:1px solid var(--border); padding:0.7rem; }}
        th {{ background:var(--surface); }}
        .cve-link {{ color: var(--accent); text-decoration: none; font-weight: 500; }}
        .cve-link:hover {{ text-decoration: underline; }}
    </style></head>
    <body>
        <header>
            <div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>
            <nav>
                <a href="/">Dashboard</a>
                <a href="/cves">CVEs</a>
                <a href="/evidence">Evidence</a>
                <a href="/assessments">Assessments</a>
                <a href="/docs">API Docs</a>
            </nav>
        </header>
        <div class="container">
            <h1>Risk Assessments</h1>
            <form method="post" action="/assessments">
                <input name="cve_id" placeholder="CVE-YYYY-NNNN" required><br>
                <select name="risk_rating" required>
                    <option value="">Risk Rating</option>
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                </select><br>
                <textarea name="recommendation" rows="3" placeholder="Recommendation" required></textarea><br>
                <input name="exploitability" placeholder="Exploitability (e.g. High, Medium, Low)"><br>
                <input name="created_by" placeholder="Analyst name" required><br>
                <button type="submit">Add Assessment</button>
            </form>
            <table>
                <tr><th>CVE</th><th>Risk</th><th>Recommendation</th><th>Exploitability</th><th>Analyst</th><th>When</th></tr>
                {rows}
            </table>
        </div>
    </body></html>
    """

@app.post("/assessments")
def assessment_create(
    cve_id: str = Form(...),
    risk_rating: str = Form(...),
    recommendation: str = Form(...),
    exploitability: str = Form(""),
    created_by: str = Form(...),
    db: Session = Depends(get_db),
):
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        raise HTTPException(400, "CVE ID must start with CVE-")
    if not db.query(CVE).filter(CVE.cve_id == cve_id).first():
        db.add(CVE(cve_id=cve_id, description="Auto-created from assessment"))
    db.add(Assessment(
        cve_id=cve_id,
        risk_rating=risk_rating,
        recommendation=recommendation,
        exploitability=exploitability or None,
        created_by=created_by,
    ))
    db.commit()
    return RedirectResponse("/assessments", status_code=303)

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
