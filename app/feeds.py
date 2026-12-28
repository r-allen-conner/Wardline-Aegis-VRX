"""Dashboard news. Fetched at most twice a day and kept in memory."""
import threading
import time
from datetime import datetime, timezone

import feedparser
import requests

from app.services.kev import URL as KEV_URL

NEWS_FEEDS = [("Bleeping Computer", "https://www.bleepingcomputer.com/feed/"),
              ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
              ("SecurityWeek", "https://www.securityweek.com/feed/")]
SHOW = 10
REFRESH_SECONDS = 12 * 60 * 60
RETRY_SECONDS = 15 * 60  # try again sooner if a source could not be read
FORCE_GAP = 60  # "Refresh now" cannot hammer the sources

_lock = threading.Lock()
_saved = {}  # source name -> items from the last good read
_state = {"tried": 0.0, "failed": False, "checked": "not yet"}


def _get(url):
    reply = requests.get(url, timeout=10, headers={"User-Agent": "WardlineAegisVRX/1.0"})
    reply.raise_for_status()
    return reply


def read_kev():
    rows = _get(KEV_URL).json()["vulnerabilities"]
    rows = sorted(rows, key=lambda r: r.get("dateAdded", ""), reverse=True)[:SHOW]
    return [{"title": f"{r['cveID']}: {r.get('vulnerabilityName', '')}",
             "link": "https://nvd.nist.gov/vuln/detail/" + r["cveID"],
             "source": "CISA KEV",
             "published": f"added {r.get('dateAdded', '?')}, fix by {r.get('dueDate', '?')}"} for r in rows]


def read_news(name, url):
    items = []
    for entry in feedparser.parse(_get(url).content).entries[:SHOW]:
        when = entry.get("published_parsed")
        items.append({"source": name, "title": entry.get("title", "No title"),
                      "link": entry.get("link", "#"),
                      "published": time.strftime("%Y-%m-%d", when) if when else "",
                      "order": time.strftime("%Y%m%d%H%M", when) if when else ""})
    if not items:
        raise ValueError("empty feed")
    return items


def mix(lists):
    """Newest first, with a fair share for each source."""
    share = -(-SHOW // max(len(lists), 1))
    picked = [item for items in lists for item in items[:share]]
    return sorted(picked, key=lambda i: i.get("order", ""), reverse=True)[:SHOW]


def latest(force=False):
    """Return (briefing, news, time last checked)."""
    with _lock:
        age = time.time() - _state["tried"]
        wait = RETRY_SECONDS if _state["failed"] else REFRESH_SECONDS
        if age >= wait or (force and age >= FORCE_GAP):
            failed = False
            readers = [("CISA KEV", read_kev)]
            readers += [(n, lambda n=n, u=u: read_news(n, u)) for n, u in NEWS_FEEDS]
            for name, read in readers:
                try:
                    _saved[name] = read()
                except Exception:
                    failed = True  # keep what we had
            _state.update(tried=time.time(), failed=failed,
                          checked=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        news = mix([_saved[n] for n, _ in NEWS_FEEDS if n in _saved])
        return _saved.get("CISA KEV", []), news, _state["checked"]
