"""The SSVC list shows five rows per page, including in the archived view."""
import re

from app.database import SessionLocal
from app.models import SSVCArchive, SSVCDecision
from app.ssvc_list import render_list


def cves(html):
    return sorted(set(re.findall(r'href="/ssvc\?cve=(PAGE-\d+)"', html)))


def test_five_per_page_and_archived_pages():
    with SessionLocal() as db:
        for number in range(12):
            db.add(SSVCDecision(cve_id=f"PAGE-{number:02d}", exploitation="none", automatable="no",
                                impact="partial", mission="low", outcome="Track", reason="r", decided_by="t"))
        db.commit()
        only = {"q": "PAGE-"}
        first = render_list(db, "", only, "nobody")
        assert len(cves(first)) == 5 and "of 12." in first and "page=3" in first
        assert len(cves(render_list(db, "", {**only, "page": "3"}, "nobody"))) == 2
        assert len(cves(render_list(db, "", {**only, "page": "99"}, "nobody"))) == 2
        assert len(cves(render_list(db, "", {**only, "page": "x"}, "nobody"))) == 5

        for row in db.query(SSVCDecision).filter(SSVCDecision.cve_id.like("PAGE-%")).limit(7):
            db.add(SSVCArchive(cve_id=row.cve_id, through_id=row.id, archived_by="t"))
        db.commit()
        archived = render_list(db, "", {**only, "archived": "1"}, "nobody")
        assert len(cves(archived)) == 5 and "of 7." in archived and "archived=1&amp;page=2" in archived
        assert "of 5." in render_list(db, "", only, "nobody")
