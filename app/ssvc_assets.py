"""Default SSVC Mission and Well-Being impact for each asset."""
from html import escape

from fastapi import Depends, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.models import Asset, Finding
from app.services.ssvc import MISSION


def default_mission(db: Session, cve_id: str):
    """Highest setting among assets with a finding for this CVE that is not verified closed."""
    rows = (db.query(Asset).join(Finding, Finding.asset_id == Asset.id)
            .filter(Finding.cve_id == cve_id, Finding.status.is_distinct_from("Verified Closed")).all())
    rated = [a for a in rows if a.mission_impact in MISSION]
    if not rated:
        return "", "No mission setting from linked findings, so Mission and well-being is your call."
    top = max(rated, key=lambda a: MISSION.index(a.mission_impact))
    name = top.hostname or top.ip or f"asset {top.id}"
    return top.mission_impact, f"Mission and well-being set to {top.mission_impact} from asset {name} (highest linked)."


def install_ssvc_assets(app, admin_user, get_db, sessions) -> None:
    def refused(request):
        if request.cookies.get("session") not in sessions:
            return RedirectResponse("/login", status_code=303)
        return HTMLResponse("Admins only.", status_code=403)

    @app.get("/ssvc/assets", response_class=HTMLResponse)
    def mission_page(request: Request, msg: str = Query(""), db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        rows = ""
        for a in db.query(Asset).order_by(Asset.hostname).all():
            options = "".join(
                f'<option value="{v}"{" selected" if (a.mission_impact or "") == v else ""}>{v.title() or "Not set"}</option>'
                for v in ("",) + MISSION)
            rows += (f"<tr><td>{escape(a.hostname or a.ip or str(a.id))}</td><td>{escape(a.owner or '-')}</td>"
                     f"<td>{escape(a.criticality or '-')}</td><td><select name=\"mission_{a.id}\">{options}</select></td></tr>")
        rows = rows or '<tr><td colspan="4">No assets yet. Import them on the Assets page.</td></tr>'
        note = f"<p><strong>{escape(msg)}</strong></p>" if msg else ""
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Mission impact</title><link rel="stylesheet" href="/static/aegis-theme.css">
<style>.card {{ max-width:860px; margin:1.5rem auto; }}</style></head>
<body>
<div class="card">
<h2>Mission and well-being per asset</h2>
{note}
<p>How much do essential functions and public safety depend on each asset?
SSVC suggestions use the highest setting among assets with an open finding for the CVE.</p>
<form method="post" action="/ssvc/assets">
<table><tr><th>Asset</th><th>Owner</th><th>Criticality</th><th>Mission impact</th></tr>{rows}</table>
<button>Save</button>
</form>
<p><a href="/ssvc">Back to SSVC</a></p>
</div>
</body></html>"""

    @app.post("/ssvc/assets")
    async def mission_save(request: Request, db: Session = Depends(get_db)):
        if not admin_user(request, db):
            return refused(request)
        form = await request.form(max_fields=50000)
        changed = 0
        for asset in db.query(Asset).all():
            value = form.get(f"mission_{asset.id}")
            if value is None or value not in ("",) + MISSION:
                continue
            if (asset.mission_impact or "") != value:
                asset.mission_impact = value or None
                changed += 1
        db.commit()
        return RedirectResponse(f"/ssvc/assets?msg=Saved.+{changed}+asset(s)+changed.", status_code=303)
