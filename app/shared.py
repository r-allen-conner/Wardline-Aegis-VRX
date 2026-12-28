"""Sign-in state and helpers used by several pages."""
from app.security import cell, h, DEFAULT_PASSWORDS
from app.models import Asset
from app.models import CVE
from fastapi import HTTPException
from fastapi.responses import RedirectResponse
from fastapi import Request
from sqlalchemy.orm import Session
from app.models import User
from openpyxl import Workbook
import csv
import feedparser
import io
from urllib.parse import quote
import requests


def nav_active(path: str, current: str) -> str:
    return "active" if path == current else ""


sessions = {}


ADMIN_USER = "admin"


ADMIN_PASS = "change-me-now"


KEV_FEEDS = [("CISA KEV", "https://www.cisa.gov/cybersecurity-advisories/all.xml")]


NEWS_FEEDS = [("Bleeping Computer", "https://www.bleepingcomputer.com/feed/")]


def get_rss_items(feeds, limit=8):
    items = []
    for name, url in feeds:
        try:
            feed = feedparser.parse(url)
            for entry in feed.entries[:6]:
                # Keep only the date tokens so the time (and trailing "1") never appears
                raw = (entry.get("published") or "").strip()
                parts = raw.split()
                published = " ".join(parts[:4]) if len(parts) >= 4 else raw[:16]

                items.append({
                    "source": name,
                    "title": entry.get("title", "No title"),
                    "link": entry.get("link", "#"),
                    "published": published,
                })
        except Exception:
            continue
    return items[:limit]


def enrich_cve(cve_id: str) -> dict:
    result = {"description": None, "cvss_score": None, "severity": None,
              "published": None, "last_modified": None, "kev": False, "epss": None}
    try:
        r = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=10)
        if r.status_code == 200:
            data = r.json()
            if data.get("vulnerabilities"):
                vuln = data["vulnerabilities"][0]["cve"]
                result["description"] = vuln.get("descriptions", [{}])[0].get("value")
                result["published"] = vuln.get("published")
                result["last_modified"] = vuln.get("lastModified")
                metrics = vuln.get("metrics", {})
                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0]["cvssData"]
                    result["cvss_score"] = cvss.get("baseScore")
                    result["severity"] = cvss.get("baseSeverity")
        kev = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=10)
        if kev.status_code == 200:
            for item in kev.json().get("vulnerabilities", []):
                if item.get("cveID") == cve_id:
                    result["kev"] = True
                    break
        epss = requests.get(f"https://api.first.org/data/v1/epss?cve={cve_id}", timeout=8)
        if epss.status_code == 200:
            epss_data = epss.json().get("data", [])
            if epss_data:
                result["epss"] = float(epss_data[0].get("epss", 0))
    except Exception:
        pass
    return result


def require_auth(request: Request):
    sid = request.cookies.get("session")
    if not sid or sid not in sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return sessions[sid]


def generate_csv(rows, headers):
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=headers)
    writer.writeheader()
    for row in rows:
        writer.writerow({key: cell(value) for key, value in row.items()})
    output.seek(0)
    return output.getvalue()


def generate_xlsx(rows, headers, sheet_name="Sheet1"):
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_name
    ws.append(headers)
    for row in rows:
        ws.append([cell(row.get(h)) for h in headers])
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    return output


KEYWORDS = ["windows", "linux", "ubuntu", "debian", "centos", "redhat", "rhel", "macos", "apple",
            "cisco", "vmware", "oracle", "apache", "nginx", "microsoft", "office", "exchange",
            "chrome", "firefox", "adobe", "java", "python", "docker", "kubernetes"]


def find_matching_assets(cve: CVE, assets: list) -> list:
    if not cve.description:
        return []
    desc = cve.description.lower()
    matches = []
    for a in assets:
        fields = " ".join([a.os or "", a.hostname or "", a.notes or ""]).lower()
        for kw in KEYWORDS:
            if kw in desc and kw in fields:
                matches.append(a)
                break
    return matches


def find_matching_cves(asset: Asset, cves: list) -> list:
    fields = " ".join([asset.os or "", asset.hostname or "", asset.notes or ""]).lower()
    if not fields.strip():
        return []
    matches = []
    for c in cves:
        if not c.description:
            continue
        desc = c.description.lower()
        for kw in KEYWORDS:
            if kw in fields and kw in desc:
                matches.append(c)
                break
    return matches


def flash_html(msg: str | None, error: str | None) -> str:
    if error:
        return f'''<div class="alert alert-error">{h(error)}</div>'''
    if msg:
        return f'''<div class="alert alert-success">{h(msg)}</div>'''
    return ""


# ---- User management (admin only) ----
def _admin_user(request: Request, db: Session):
    username = sessions.get(request.cookies.get("session"))
    user = db.query(User).filter(User.username == username).first() if username else None
    return user if user and user.role == "admin" else None


def _users_back(message: str):
    return RedirectResponse("/users?msg=" + quote(message), status_code=303)


def _hash_password(password: str):
    from passlib.context import CryptContext
    return CryptContext(schemes=["bcrypt"]).hash(password)


def _password_ok(password: str):
    return len(password) >= 12 and len(password.encode()) <= 72 and password not in DEFAULT_PASSWORDS
