"""Pages and actions: exports."""
from app.security import SafeCsv, cell
from fastapi import APIRouter
from app.models import Assessment
from app.models import Asset
from io import BytesIO
from app.models import CVE
from fastapi import Depends
from app.models import Evidence
from app.models import ExceptionRequest
from app.models import Finding
from fastapi import HTTPException
from fastapi.responses import JSONResponse
from fastapi import Query
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from fastapi.responses import StreamingResponse
from io import StringIO
from app.shared import generate_csv
from app.shared import generate_xlsx
from app.database import get_db
import io
import pandas as pd
from app.shared import require_auth
from app.services import ssvc_views
from app.services.scorecard import weekly_scorecard

router = APIRouter()


@router.get("/export/cves")
def export_cves(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    cves = db.query(CVE).all()
    headers = ["cve_id", "description", "cvss_score", "severity", "published", "last_modified", "kev", "epss", "created_at"]
    rows = [{
        "cve_id": c.cve_id,
        "description": c.description or "",
        "cvss_score": c.cvss_score,
        "severity": c.severity or "",
        "published": c.published or "",
        "last_modified": c.last_modified or "",
        "kev": "Yes" if c.kev else "No",
        "epss": c.epss,
        "created_at": str(c.created_at),
    } for c in cves]
    latest = ssvc_views.latest_decisions(db)
    headers += ssvc_views.COLUMNS
    for row in rows:
        row.update(ssvc_views.export_columns(latest.get(row["cve_id"])))
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "CVEs")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=cves.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=cves.csv"})


@router.get("/export/assets")
def export_assets(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    assets = db.query(Asset).all()
    headers = ["hostname", "ip", "os", "owner", "criticality", "source", "notes", "created_at"]
    rows = [{
        "hostname": a.hostname or "",
        "ip": a.ip or "",
        "os": a.os or "",
        "owner": a.owner or "",
        "criticality": a.criticality or "",
        "source": a.source or "",
        "notes": a.notes or "",
        "created_at": str(a.created_at),
    } for a in assets]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Assets")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=assets.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=assets.csv"})


@router.get("/export/evidence")
def export_evidence(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    notes = db.query(Evidence).all()
    headers = ["cve_id", "note", "created_by", "created_at"]
    rows = [{
        "cve_id": n.cve_id,
        "note": n.note or "",
        "created_by": n.created_by or "",
        "created_at": str(n.created_at),
    } for n in notes]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Evidence")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=evidence.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=evidence.csv"})


@router.get("/export/assessments")
def export_assessments(request: Request, format: str = Query("csv"), db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Assessment).all()
    headers = ["cve_id", "risk_rating", "recommendation", "exploitability", "created_by", "created_at"]
    rows = [{
        "cve_id": a.cve_id,
        "risk_rating": a.risk_rating or "",
        "recommendation": a.recommendation or "",
        "exploitability": a.exploitability or "",
        "created_by": a.created_by or "",
        "created_at": str(a.created_at),
    } for a in items]
    if format == "xlsx":
        data = generate_xlsx(rows, headers, "Assessments")
        return StreamingResponse(data, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                 headers={"Content-Disposition": "attachment; filename=assessments.xlsx"})
    else:
        data = generate_csv(rows, headers)
        return StreamingResponse(io.BytesIO(data.encode()), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=assessments.csv"})


@router.get("/export/scorecard")
def export_scorecard_handler(request: Request, format: str = "scorecard-pdf", db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    if format == "findings-csv":
        return RedirectResponse("/export/findings.csv")
    if format == "findings-xlsx":
        return RedirectResponse("/export/findings.xlsx")
    if format == "findings-json":
        return RedirectResponse("/export/findings.json")
    if format == "exceptions-csv":
        return RedirectResponse("/export/exceptions.csv")
    if format == "exceptions-xlsx":
        return RedirectResponse("/export/exceptions.xlsx")
    if format == "exceptions-json":
        exceptions = db.query(ExceptionRequest).all()
        return JSONResponse(
            content=[{"id": e.id, "finding_id": e.finding_id, "status": e.status, "rationale": e.rationale, "risk_owner": e.risk_owner, "expiration_date": str(e.expiration_date) if e.expiration_date else None} for e in exceptions],
            headers={"Content-Disposition": "attachment; filename=exceptions.json"}
        )
    if format == "scorecard-pdf":
        return RedirectResponse("/export/scorecard.pdf")
    if format == "scorecard-json":
        data = weekly_scorecard(db)
        return JSONResponse(
            content=data,
            headers={"Content-Disposition": "attachment; filename=scorecard.json"}
        )
    if format == "scorecard-csv":
        data = weekly_scorecard(db)
        output = StringIO()
        writer = SafeCsv(output)
        writer.writerow(["Metric", "Value"])
        for k, v in data.items():
            if k != "generated":
                writer.writerow([k.replace("_", " ").title(), v])
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=scorecard_metrics.csv"}
        )
    return RedirectResponse("/scorecard")


@router.get("/export/findings.csv")
def export_findings_csv(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Finding).order_by(Finding.discovered_at.desc()).all()
    latest = ssvc_views.latest_decisions(db)
    output = StringIO()
    writer = SafeCsv(output)
    writer.writerow(["CVE", "Asset", "Severity", "Priority", "Status", "Owner", "Due Date", "Closed Date", "Source", "Created By", "SSVC"])
    for f in items:
        writer.writerow([
            f.cve_id,
            f.asset.hostname if f.asset else "",
            f.severity or "",
            f.priority or "",
            f.status or "",
            f.owner or "",
            f.due_date.strftime("%Y-%m-%d") if f.due_date else "",
            f.closed_at.strftime("%Y-%m-%d") if f.closed_at else "",
            f.source or "",
            f.created_by or "",
            ssvc_views.outcome_of(latest, f.cve_id)
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=findings.csv"}
    )


@router.get("/export/findings.xlsx")
def export_findings_xlsx(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(Finding).order_by(Finding.discovered_at.desc()).all()
    latest = ssvc_views.latest_decisions(db)
    data = []
    for f in items:
        data.append({
            "CVE": f.cve_id,
            "Asset": f.asset.hostname if f.asset else "",
            "Severity": f.severity or "",
            "Priority": f.priority or "",
            "Status": f.status or "",
            "Owner": f.owner or "",
            "Due Date": f.due_date.strftime("%Y-%m-%d") if f.due_date else "",
            "Closed Date": f.closed_at.strftime("%Y-%m-%d") if f.closed_at else "",
            "Source": f.source or "",
            "Created By": f.created_by or "",
            "SSVC": ssvc_views.outcome_of(latest, f.cve_id)
        })
    df = pd.DataFrame([{k: cell(v) for k, v in row.items()} for row in data])
    output = BytesIO()
    df.to_excel(output, index=False, engine="openpyxl")
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=findings.xlsx"}
    )


@router.get("/export/exceptions.csv")
def export_exceptions_csv(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).all()
    output = StringIO()
    writer = SafeCsv(output)
    writer.writerow(["CVE", "Asset", "Status", "Risk Owner", "Expiration", "Created By", "Decided By", "Rationale"])
    for e in items:
        writer.writerow([
            e.cve_id or (e.finding.cve_id if e.finding else ""),
            e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else ""),
            e.status or "",
            e.risk_owner or "",
            e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "",
            e.created_by or "",
            e.approved_by or "",
            e.rationale or ""
        ])
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=exceptions.csv"}
    )


@router.get("/export/exceptions.xlsx")
def export_exceptions_xlsx(request: Request, db: Session = Depends(get_db)):
    try:
        require_auth(request)
    except HTTPException:
        return RedirectResponse("/login")
    items = db.query(ExceptionRequest).order_by(ExceptionRequest.created_at.desc()).all()
    data = []
    for e in items:
        data.append({
            "CVE": e.cve_id or (e.finding.cve_id if e.finding else ""),
            "Asset": e.asset.hostname if e.asset else (e.finding.asset.hostname if e.finding and e.finding.asset else ""),
            "Status": e.status or "",
            "Risk Owner": e.risk_owner or "",
            "Expiration": e.expiration_date.strftime("%Y-%m-%d") if e.expiration_date else "",
            "Created By": e.created_by or "",
            "Decided By": e.approved_by or "",
            "Rationale": e.rationale or ""
        })
    df = pd.DataFrame([{k: cell(v) for k, v in row.items()} for row in data])
    output = BytesIO()
    df.to_excel(output, index=False, engine="openpyxl")
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=exceptions.xlsx"}
    )
