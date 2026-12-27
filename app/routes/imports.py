"""Pages and actions: imports."""
from fastapi import APIRouter
from fastapi import Depends
from fastapi import File
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from fastapi import UploadFile
from app.database import get_db
from app.templating import templates as page_templates
from app.services.vendor_templates import get_template
from app.services.vendor_templates import list_templates
from app.shared import require_auth

router = APIRouter()


@router.get("/import", response_class=HTMLResponse)
def import_page(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    templates = list_templates()
    options = "".join(
        f'<option value="{t["key"]}">{t["name"]} - {t["description"]}</option>'
        for t in templates
    )
    return page_templates.TemplateResponse(request, "import.html", {
        "options": options,
    })


@router.post("/import/upload")
async def import_upload(request: Request, vendor: str = Form(...), file: UploadFile = File(...), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    template = get_template(vendor)
    if not template:
        return HTMLResponse("<h2>Unknown template</h2><a href='/import'>Back</a>")
    content = await file.read()
    text = content.decode("utf-8", errors="ignore")
    return HTMLResponse(f"""
    <html><body style="font-family:sans-serif;padding:2rem;background:#0f1218;color:#e8eaed;">
        <h2>Import received</h2>
        <p>Template: {template['name']}</p>
        <p>File size: {len(content)} bytes</p>
        <p>Approx rows: {text.count(chr(10))}</p>
        <p><a href="/import" style="color:#4d8eff;">Import another</a> · <a href="/findings" style="color:#4d8eff;">View Findings</a></p>
    </body></html>
    """)
