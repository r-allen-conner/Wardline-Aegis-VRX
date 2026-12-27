"""Pages and actions: assets."""
from fastapi import APIRouter
from app.models import Asset
from app.models import CVE
from fastapi import Depends
from fastapi import File
from fastapi import Form
from fastapi.responses import HTMLResponse
from fastapi import HTTPException
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from fastapi import UploadFile
import csv
from app.shared import find_matching_cves
from app.database import get_db
from app.templating import templates
from app.import_templates import get_mapping
from app.import_templates import get_template_choices
import io
from openpyxl import load_workbook
from app.shared import require_auth

router = APIRouter()


@router.get("/assets", response_class=HTMLResponse)
def assets_list(request: Request, msg: str = Query(None), error: str = Query(None), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    assets = db.query(Asset).order_by(Asset.created_at.desc()).limit(200).all()
    cves = db.query(CVE).all()

    matched = {}
    for a in assets:
        matches = find_matching_cves(a, cves)
        names = ", ".join(m.cve_id for m in matches[:4]) or "-"
        if len(matches) > 4:
            names += f" (+{len(matches)-4})"
        matched[a.id] = names
    return templates.TemplateResponse(request, "assets.html", {
        "assets": assets, "matched": matched, "choices": get_template_choices(), "msg": msg, "error": error})


@router.post("/assets/import")
async def assets_import(request: Request, file: UploadFile = File(...), template: str = Form("generic"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    content = await file.read()
    filename = file.filename.lower()
    rows = []
    try:
        if filename.endswith(".csv"):
            text = content.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text))
            rows = list(reader)
        elif filename.endswith(".xlsx"):
            wb = load_workbook(io.BytesIO(content), read_only=True)
            ws = wb.active
            headers = [cell.value for cell in next(ws.iter_rows(min_row=1, max_row=1))]
            for row in ws.iter_rows(min_row=2, values_only=True):
                rows.append(dict(zip(headers, row)))
        else:
            return RedirectResponse("/assets?error=Only+CSV+or+XLSX+files+are+supported", status_code=303)
    except Exception:
        return RedirectResponse("/assets?error=Could+not+parse+the+file", status_code=303)

    count = 0
    mapping = get_mapping(template)
    def pick(row, field):
        wanted = {c.strip().lower() for c in mapping.get(field, [])}
        for k, v in row.items():
            if k is not None and k.strip().lower() in wanted and v not in (None, ""):
                return str(v).strip()
        return ""
    for r in rows:
        db.add(Asset(
            hostname=pick(r, "hostname"),
            ip=pick(r, "ip"),
            os=pick(r, "os"),
            owner=pick(r, "owner"),
            criticality=pick(r, "criticality"),
            source=pick(r, "source") or "Import",
            notes=pick(r, "notes"),
        ))
        count += 1
    db.commit()
    return RedirectResponse(f"/assets?msg=Imported+{count}+assets", status_code=303)


@router.get("/assets/delete/{asset_id}")
def delete_asset(request: Request, asset_id: int, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    a = db.query(Asset).filter(Asset.id == asset_id).first()
    if a:
        db.delete(a)
        db.commit()
    return RedirectResponse("/assets?msg=Asset+deleted", status_code=303)


@router.post("/assets/delete-selected")
def delete_selected_assets(request: Request, ids: list[int] = Form([]), db: Session = Depends(get_db)):
    try: require_auth(request)
    except HTTPException: return RedirectResponse("/login")
    if ids:
        db.query(Asset).filter(Asset.id.in_(ids)).delete(synchronize_session=False)
        db.commit()
    return RedirectResponse("/assets?msg=Selected+assets+deleted", status_code=303)
