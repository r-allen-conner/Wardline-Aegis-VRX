from fastapi import FastAPI, Depends
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session
from app.database import get_db, engine, Base
from app.models import CVE, Evidence, Assessment
import os

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)

os.makedirs("data", exist_ok=True)
Base.metadata.create_all(bind=engine)

@app.get("/", response_class=HTMLResponse)
def root(db: Session = Depends(get_db)):
    cve_count = db.query(CVE).count()
    evidence_count = db.query(Evidence).count()
    assessment_count = db.query(Assessment).count()
    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #0f0f1a; color: #e0e0e0; }}
            header {{ background: #1a1a2e; padding: 1rem; border-radius: 8px; }}
            .cards {{ display: flex; gap: 1rem; margin-top: 2rem; }}
            .card {{ background: #1a1a2e; padding: 1.5rem; border-radius: 8px; min-width: 160px; text-align: center; }}
            .card h3 {{ margin: 0 0 0.5rem 0; font-size: 2rem; }}
            a {{ color: #6ea8fe; }}
        </style>
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
            <p>Phase 1 Foundation</p>
        </header>
        <main>
            <h2>Dashboard</h2>
            <div class="cards">
                <div class="card">
                    <h3>{cve_count}</h3>
                    <p>CVEs</p>
                </div>
                <div class="card">
                    <h3>{evidence_count}</h3>
                    <p>Evidence Notes</p>
                </div>
                <div class="card">
                    <h3>{assessment_count}</h3>
                    <p>Assessments</p>
                </div>
            </div>
            <p style="margin-top: 2rem;">
                <a href="/evidence">Evidence</a> ·
                <a href="/assessments">Assessments</a> ·
                <a href="/docs">API Docs</a>
            </p>
        </main>
    </body>
    </html>
    """

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
