"""Seed Wardline Aegis VRX with realistic production-style data."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from datetime import datetime, timedelta
from app.database import SessionLocal, engine, Base
from app.models import CVE, Asset, Evidence, Assessment, Finding, ExceptionRequest, User
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def seed():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Ensure admin exists
        if not db.query(User).filter(User.username == "admin").first():
            db.add(User(
                username="admin",
                email="admin@wardline.local",
                hashed_password=pwd_context.hash("change-me-now"),
                full_name="Administrator",
                role="admin"
            ))
            db.commit()

        # Sample CVEs
        cves = [
            CVE(cve_id="CVE-2021-44228", description="Log4Shell RCE", severity="Critical", cvss_score=10.0, kev=True, epss=0.97),
            CVE(cve_id="CVE-2024-3094", description="XZ Utils backdoor", severity="Critical", cvss_score=10.0, kev=True, epss=0.89),
            CVE(cve_id="CVE-2023-23397", description="Microsoft Outlook elevation of privilege", severity="High", cvss_score=9.8, kev=True, epss=0.72),
            CVE(cve_id="CVE-2024-21413", description="Microsoft Outlook RCE", severity="High", cvss_score=9.8, kev=False, epss=0.41),
            CVE(cve_id="CVE-2025-12345", description="Example medium severity issue", severity="Medium", cvss_score=6.5, kev=False, epss=0.08),
        ]
        for c in cves:
            if not db.query(CVE).filter(CVE.cve_id == c.cve_id).first():
                db.add(c)
        db.commit()

        # Sample Assets
        assets = [
            Asset(hostname="dc01", ip="10.0.1.10", os="Windows Server 2022", owner="IT", criticality="Critical", source="CMDB"),
            Asset(hostname="web01", ip="10.0.1.20", os="Ubuntu 22.04", owner="Web Team", criticality="High", source="CMDB"),
            Asset(hostname="db01", ip="10.0.1.30", os="Red Hat Enterprise Linux 9", owner="DBA", criticality="Critical", source="CMDB"),
            Asset(hostname="app01", ip="10.0.1.40", os="Windows Server 2019", owner="App Team", criticality="High", source="CMDB"),
        ]
        for a in assets:
            if not db.query(Asset).filter(Asset.hostname == a.hostname).first():
                db.add(a)
        db.commit()

        
        # Sample Evidence
        evidence = [
            Evidence(cve_id="CVE-2021-44228", note="Confirmed on web01 via scanner. Patch pending.", created_by="admin"),
            Evidence(cve_id="CVE-2024-3094", note="XZ package present on db01. Under investigation.", created_by="admin"),
        ]
        for e in evidence:
            db.add(e)

        # Sample Assessments
        assessments = [
            Assessment(cve_id="CVE-2021-44228", risk_rating="Critical", recommendation="Patch immediately. Block outbound LDAP.", exploitability="Likely", status="Open", decision="Mitigate", created_by="admin"),
            Assessment(cve_id="CVE-2023-23397", risk_rating="High", recommendation="Apply Microsoft update. Monitor for exploitation.", exploitability="Possible", status="Open", decision="Mitigate", created_by="admin"),
        ]
        for a in assessments:
            db.add(a)

        # Sample Findings
        from datetime import datetime, timedelta
        findings = [
            Finding(cve_id="CVE-2021-44228", severity="Critical", owner="IT", status="Open", source="Tenable", discovered_at=datetime.utcnow()-timedelta(days=5), due_date=datetime.utcnow()+timedelta(days=2), created_by="admin"),
            Finding(cve_id="CVE-2024-3094", severity="Critical", owner="DBA", status="Open", source="Manual", discovered_at=datetime.utcnow()-timedelta(days=2), due_date=datetime.utcnow()+timedelta(days=5), created_by="admin"),
        ]
        for f in findings:
            db.add(f)

        # Sample Exception
        db.add(ExceptionRequest(cve_id="CVE-2025-12345", rationale="Legacy system scheduled for decommission.", risk_owner="Allen", status="Pending", created_by="admin"))

        db.commit()

        print("Demo data seeded successfully.")
        print("Login: admin / change-me-now")
    finally:
        db.close()

if __name__ == "__main__":
    seed()
