"""Bring the KEV flag on tracked CVEs up to date with CISA's catalog."""
from datetime import timedelta

import requests

from app.models import CVE, Finding
from app.services.prioritization import SEVERITIES, load_sla

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MIN_ENTRIES = 500  # the real catalog is far larger; a short list means something went wrong


def fetch_kev_ids() -> set:
    reply = requests.get(URL, timeout=15)
    reply.raise_for_status()
    ids = {item["cveID"] for item in reply.json()["vulnerabilities"]}
    if len(ids) < MIN_ENTRIES:
        raise ValueError("The KEV catalog looks incomplete.")
    return ids


def refresh_kev(db) -> str:
    """Update the flags and tighten deadlines. Raises, changing nothing, if CISA cannot be read."""
    listed = fetch_kev_ids()
    added, removed = [], []
    for cve in db.query(CVE):
        now_listed = cve.cve_id in listed
        if now_listed != bool(cve.kev):
            (added if now_listed else removed).append(cve.cve_id)
            cve.kev = now_listed

    # open findings for KEV CVEs get the shorter KEV deadline; a deadline is never made later
    tightened, sla = 0, load_sla()
    open_kev = db.query(Finding).filter(Finding.cve_id.in_(added),
                                        Finding.status.is_distinct_from("Verified Closed"))
    for finding in open_kev:
        days = sla[finding.severity if finding.severity in SEVERITIES else "Low"]["kev"]
        finding.priority, finding.sla_days = "KEV+", days
        if finding.discovered_at and finding.due_date:
            due = finding.discovered_at.replace(tzinfo=None) + timedelta(days=days)
            if due < finding.due_date.replace(tzinfo=None):
                finding.due_date = due
                tightened += 1
    db.commit()
    return (f"KEV refreshed: {len(added)} newly listed, {len(removed)} no longer listed, "
            f"{tightened} finding deadline(s) moved earlier.")
