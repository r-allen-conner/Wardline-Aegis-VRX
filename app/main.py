from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from sqlalchemy.orm import Session
from sqlalchemy import text
import os

from .database import get_db
from .api.auth import router as auth_router
from .config import get_settings
from .models import CVE

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)

os.makedirs("data", exist_ok=True)
security = HTTPBearer()
settings = get_settings()

app.include_router(auth_router, prefix="/api/v1")

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, settings.secret_key, algorithms=[settings.algorithm])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return {"username": username}
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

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
            <p><a href="/status">Database Status</a></p>
            <p><a href="/cves">CVE List</a></p>
            <p><a href="/protected">Protected Page (requires login)</a></p>
        </main>
    </body>
    </html>
    """

@app.get("/status")
def status(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        db_status = f"error: {str(e)}"
    return {"app": "ok", "database": db_status, "phase": "1"}

@app.get("/cves")
def list_cves(db: Session = Depends(get_db)):
    cves = db.query(CVE).all()
    return [{"cve_id": c.cve_id, "description": c.description, "source": c.source} for c in cves]

@app.get("/protected")
def protected(user: dict = Depends(get_current_user)):
    return {"message": "You are logged in", "user": user}

@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
