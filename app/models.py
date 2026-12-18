from sqlalchemy import Column, Integer, String, Text, DateTime, Float, Boolean, ForeignKey
from sqlalchemy.sql import func
from app.database import Base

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
