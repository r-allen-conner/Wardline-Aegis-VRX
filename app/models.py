from sqlalchemy import Column, Integer, String, Text, DateTime, Float, Boolean, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy import event
from sqlalchemy.sql import func
from app.database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    email = Column(String, unique=True)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String)
    role = Column(String, nullable=False, default="analyst")
    disabled = Column(Boolean, nullable=False, default=False, server_default="0")
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class CVE(Base):
    __tablename__ = "cves"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, unique=True, index=True, nullable=False)
    description = Column(Text)
    cvss_score = Column(Float)
    severity = Column(String)
    published = Column(String)
    last_modified = Column(String)
    kev = Column(Boolean, default=False)
    epss = Column(Float)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, index=True)
    ip = Column(String)
    os = Column(String)
    owner = Column(String)
    criticality = Column(String)
    source = Column(String)
    notes = Column(Text)
    mission_impact = Column(String)  # SSVC default: low, medium, high
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Evidence(Base):
    __tablename__ = "evidence"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, index=True)
    note = Column(Text)
    created_by = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Assessment(Base):
    __tablename__ = "assessments"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    risk_rating = Column(String)
    recommendation = Column(Text)
    exploitability = Column(String)
    status = Column(String, default="Open")
    decision = Column(String)
    compensating_controls = Column(Text)
    created_by = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    # relationship for display
    asset = relationship("Asset")

class Finding(Base):
    """Core CTEM remediation tracking object."""
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, index=True, nullable=False)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    source = Column(String, default="Manual")          # Tenable, NodeZero, Manual, etc.
    severity = Column(String)                           # Critical, High, Medium, Low
    priority = Column(String)                           # calculated
    owner = Column(String)
    status = Column(String, default="Open")             # Open, In Progress, Exception, Verified Closed
    discovered_at = Column(DateTime(timezone=True), server_default=func.now())
    due_date = Column(DateTime(timezone=True))
    sla_days = Column(Integer)
    verification_method = Column(String)                # Tenable Rescan, NodeZero Retest, Compensating Control, Other
    evidence_summary = Column(Text)
    notes = Column(Text)
    created_by = Column(String)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    closed_at = Column(DateTime(timezone=True))         # when verified closed (empty on older records)
    archived_at = Column(DateTime(timezone=True))       # set = hidden from the Findings table, not deleted
    archived_by = Column(String)
    asset = relationship("Asset")

class ExceptionRequest(Base):
    """Risk acceptance / exception workflow."""
    __tablename__ = "exception_requests"
    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True, index=True)
    cve_id = Column(String, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    rationale = Column(Text, nullable=False)
    compensating_controls = Column(Text)
    risk_owner = Column(String)
    approved_by = Column(String)
    approved_at = Column(DateTime(timezone=True))
    expiration_date = Column(DateTime(timezone=True))
    reassessment_required = Column(Boolean, default=True)
    status = Column(String, default="Pending")          # Pending, Approved, Expired, Rejected
    notes = Column(Text)
    created_by = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    finding = relationship("Finding")
    asset = relationship("Asset")


# Keep links valid: clear references when an asset or finding is deleted
def _unlink_orphans(target, connection, **kw):
    for table, column, parent in (
        ("findings", "asset_id", "assets"),
        ("assessments", "asset_id", "assets"),
        ("exception_requests", "asset_id", "assets"),
        ("exception_requests", "finding_id", "findings"),
    ):
        connection.exec_driver_sql(
            f"CREATE TRIGGER IF NOT EXISTS unlink_{table}_{column} AFTER DELETE ON {parent} "
            f"BEGIN UPDATE {table} SET {column} = NULL WHERE {column} = OLD.id; END")
        connection.exec_driver_sql(
            f"UPDATE {table} SET {column} = NULL WHERE {column} NOT IN (SELECT id FROM {parent})")

event.listen(Base.metadata, "after_create", _unlink_orphans)


class SSVCDecision(Base):
    """One SSVC decision. History is kept unless an admin permanently deletes an archived CVE."""
    __tablename__ = "ssvc_decisions"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, nullable=False, index=True)
    exploitation = Column(String, nullable=False)
    automatable = Column(String, nullable=False)
    impact = Column(String, nullable=False)
    mission = Column(String, nullable=False)
    outcome = Column(String, nullable=False)
    reason = Column(Text, nullable=False)
    decided_by = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SSVCArchive(Base):
    """CVEs tidied off the latest-decision list. A newer decision brings one back."""
    __tablename__ = "ssvc_archived"
    id = Column(Integer, primary_key=True)
    cve_id = Column(String, nullable=False, unique=True, index=True)
    through_id = Column(Integer, nullable=False)  # newest decision when archived
    archived_by = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
