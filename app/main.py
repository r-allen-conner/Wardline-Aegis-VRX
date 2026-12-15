from fastapi import FastAPI

app = FastAPI(
    title="Wardline Aegis VRX",
    description="Vulnerability Research eXchange - Phase 1 Foundation",
    version="0.1.0",
)


@app.get("/")
def root():
    return {"message": "Wardline Aegis VRX Online"}


@app.get("/health")
def health():
    return {"status": "ok", "phase": "1"}
