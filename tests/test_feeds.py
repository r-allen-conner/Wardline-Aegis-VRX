from app import feeds


def test_feeds_are_cached_and_survive_failure(monkeypatch):
    calls = []
    monkeypatch.setattr(feeds, "_saved", {})
    monkeypatch.setattr(feeds, "_state", {"tried": 0.0, "failed": False, "checked": "not yet"})
    monkeypatch.setattr(feeds, "read_kev", lambda: calls.append(1) or [{"title": "kev"}])
    monkeypatch.setattr(feeds, "read_news", lambda n, u: [{"title": n, "order": "1"}] * 10)
    briefing, news, _ = feeds.latest()
    feeds.latest()
    assert len(calls) == 1 and len(news) == 10
    assert len({i["title"] for i in news}) == 3

    def broken():
        raise OSError("offline")

    monkeypatch.setattr(feeds, "read_kev", broken)
    feeds._state["tried"] = 0.0
    assert feeds.latest()[0] == briefing
