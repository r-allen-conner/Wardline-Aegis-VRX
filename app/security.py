"""Blocks forged requests and slows down password guessing."""
import csv
import time
from html import escape
from urllib.parse import urlsplit

from fastapi.responses import HTMLResponse

MAX_FAILS, LOCK_SECONDS = 5, 15 * 60
_fails = {}
IDLE_SECONDS, MAX_SECONDS = 30 * 60, 8 * 60 * 60
_seen = {}  # session id -> (signed in at, last used at)


def h(value) -> str:
    """Show stored or typed text as plain text, never as page code."""
    return escape(str(value), quote=True)


def safe_link(url) -> str:
    """Only allow web addresses as links."""
    return url if str(url).lower().startswith(("http://", "https://")) else "#"


def cell(value):
    """Stop a spreadsheet from running typed text as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


class SafeCsv:
    """A CSV writer that makes every value safe first."""

    def __init__(self, output):
        self._writer = csv.writer(output)

    def writerow(self, values):
        self._writer.writerow([cell(v) for v in values])


def forged(request) -> bool:
    """True when a change was not requested by one of our own pages."""
    if request.method in ("GET", "HEAD", "OPTIONS") and "/delete" not in request.url.path:
        return False
    if request.headers.get("sec-fetch-site", "same-origin") != "same-origin":
        return True
    source = request.headers.get("origin") or request.headers.get("referer") or ""
    return urlsplit(source).netloc != request.headers.get("host")


def locked(key) -> bool:
    recent = [t for t in _fails.get(key, []) if time.time() - t < LOCK_SECONDS]
    _fails[key] = recent
    return len(recent) >= MAX_FAILS


def failed(key) -> None:
    _fails.setdefault(key, []).append(time.time())


def cleared(key) -> None:
    _fails.pop(key, None)


def expire(sessions, sid) -> None:
    """Sign a session out after 30 idle minutes, or 8 hours in total."""
    if sid not in sessions:
        _seen.pop(sid, None)
        return
    now = time.time()
    start, last = _seen.get(sid, (now, now))
    if now - last > IDLE_SECONDS or now - start > MAX_SECONDS:
        sessions.pop(sid, None)
        _seen.pop(sid, None)
    else:
        _seen[sid] = (start, now)


def install_security(app, sessions) -> None:
    @app.middleware("http")
    async def block_forged(request, call_next):
        expire(sessions, request.cookies.get("session"))
        if forged(request):
            return HTMLResponse("Blocked: this request did not come from a Wardline Aegis VRX page.", status_code=403)
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response
