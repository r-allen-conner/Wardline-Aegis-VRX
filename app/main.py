from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import os

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)

os.makedirs("data", exist_ok=True)

@app.get("/", response_class=HTMLResponse)
def root():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Wardline Aegis VRX</title>
        <style>
            body { font-family: system-ui, sans-serif; margin: 2rem; }
            header { background: #1a1a2e; color: white; padding: 1rem; }
        </style>
    </head>
    <body>
        <header>
            <h1>WARDLINE AEGIS VRX</h1>
        </header>
        <main>
            <h2>Dashboard</h2>
            <p>Phase 1 Foundation is running.</p>
            <p>Status: Online</p>
        </main>
    </body>
    </html>
    """

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
