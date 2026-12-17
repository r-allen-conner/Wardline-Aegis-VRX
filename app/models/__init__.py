from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.sql import func
from ..database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    email = Column(String, unique=True)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String)
    role = Column(String, nullable=False, default="analyst")
    created_at = Column(DateTime, server_default=func.now())

class CVE(Base):
    __tablename__ = "cves"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, unique=True, nullable=False, index=True)
    description = Column(Text)
    source = Column(String)
    created_at = Column(DateTime, server_default=func.now())

class Evidence(Base):
    __tablename__ = "evidence_notes"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, ForeignKey("cves.cve_id"), nullable=False)
    note = Column(Text, nullable=False)
    created_by = Column(String)
    created_at = Column(DateTime, server_default=func.now())

class Assessment(Base):
    __tablename__ = "assessments"
    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, ForeignKey("cves.cve_id"), nullable=False)
    risk_rating = Column(String, nullable=False)
    recommendation = Column(Text, nullable=False)
    exploitability = Column(String)
    created_by = Column(String)
    created_at = Column(DateTime, server_default=func.now())
