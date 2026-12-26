"""One grouped menu for every page. Edit MENU to change the links."""
import re
from html import escape
from fastapi import Request
from fastapi.responses import Response
from app.database import SessionLocal
from app.models import User

MENU = [
    ("Dashboard", "/"),
    ("Vulnerabilities", [("CVEs", "/cves"), ("Assets", "/assets"), ("Import", "/import")]),
    ("Analysis", [("Evidence", "/evidence"), ("Assessments", "/assessments"), ("AI Builder", "/ai/builder"),
                  ("Justification", "/justification"), ("SSVC", "/ssvc"), ("TimeScope", "/timescope")]),
    ("Remediation", [("Findings", "/findings"), ("Exceptions", "/exceptions")]),
    ("Scoring", [("Scorecard", "/scorecard"), ("Auto Scoreboard", "/scoreboard/auto")]),
    ("Admin", [("Settings", "/settings"), ("Users", "/users")]),
    ("Logout", "/logout"),
]

# Shared look for every page (the login page keeps its own design)
ASSETS = ('<link rel="stylesheet" href="/static/aegis-theme.css">'
          '<link rel="stylesheet" href="/static/aegis-ui.css">'
          '<script src="/static/aegis-ui.js" defer></script>'
          '<link rel="stylesheet" href="/static/aegis-themes.css">'
          '<script src="/static/aegis-themes.js"></script>')

STYLE = """<style>
.brand{display:flex;flex-wrap:wrap;align-items:center;gap:.75rem}
.aegis-nav{display:flex;flex-wrap:wrap;gap:.25rem;align-items:center}
.aegis-nav a,.aegis-nav summary{display:block;margin:0;font-size:.95rem;color:#c9d1e0;text-decoration:none;padding:.45rem .8rem;border-radius:8px;cursor:pointer;list-style:none;white-space:nowrap}
.aegis-nav summary::after{content:" \\25BE"}
.aegis-nav a:hover,.aegis-nav summary:hover{background:#252c3a;color:#fff}
.aegis-nav .on{background:#4d8eff;color:#fff}
.aegis-nav details{position:relative;margin:0}
.aegis-nav .drop{position:absolute;left:0;top:110%;z-index:50;min-width:11rem;display:flex;flex-direction:column;background:#1a1f2a;border:1px solid #2d3444;border-radius:10px;padding:.35rem}
</style>"""

def build(path, is_admin):
    def link(label, url):
        on = ' class="on"' if path == url else ""
        return f'<a href="{url}"{on}>{label}</a>'
    html = STYLE + '<nav class="aegis-nav">'
    for label, target in MENU:
        if isinstance(target, str):
            html += link(label, target)
            continue
        items = [(l, u) for l, u in target if is_admin or u != "/users"]
        on = ' class="on"' if path in [u for _, u in items] else ""
        html += (f'<details name="menu"><summary{on}>{label}</summary><div class="drop">'
                 + "".join(link(l, u) for l, u in items) + "</div></details>")
    return html + "</nav>"

def install_nav(app, sessions):
    @app.middleware("http")
    async def grouped_nav(request: Request, call_next):
        response = await call_next(request)
        if "text/html" not in response.headers.get("content-type", ""):
            return response
        body = b"".join([chunk async for chunk in response.body_iterator]).decode("utf-8")
        username = sessions.get(request.cookies.get("session"))
        is_admin = False
        who = None
        if username:
            with SessionLocal() as db:
                user = db.query(User).filter(User.username == username).first()
                is_admin = bool(user and user.role == "admin")
                if user:
                    who = (user.username, user.role)
        menu = build(request.url.path, is_admin)
        body, found = re.subn(r"<nav\b[^>]*>.*?</nav>", lambda m: menu, body, count=1, flags=re.S)
        if not found and username and request.url.path != "/login":  # pages without a menu
            header = '<header><div class="brand"><h1>WARDLINE AEGIS VRX</h1></div>' + menu + "</header>"
            body = body.replace("<body>", "<body>" + header, 1)
        if who and request.url.path != "/login":  # name and role beside the title
            title = "<h1>WARDLINE AEGIS VRX</h1>"
            badge = ('<span class="aegis-who" style="padding:.35rem .7rem;font-size:.85rem;white-space:nowrap;border-radius:8px;'
                     'color:var(--text,#c9d1e0);border:1px solid var(--border,#2d3444)">'
                     f'{escape(who[0])} &middot; {escape(who[1].title())}</span>')
            body = body.replace(title, title + badge, 1)
        if request.url.path != "/login":
            body = body.replace("</head>", ASSETS + "</head>", 1)
        new = Response(body, status_code=response.status_code)
        new.raw_headers = [h for h in response.raw_headers if h[0] != b"content-length"]
        new.raw_headers.append((b"content-length", str(len(new.body)).encode()))
        return new
