"""Database models for scan persistence."""

from __future__ import annotations

import datetime

from sqlalchemy import Column, Integer, String, Float, Boolean, Text, DateTime, JSON, ForeignKey
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target = Column(String(2048), nullable=False)
    status = Column(String(50), default="running")  # running, completed, failed
    start_time = Column(DateTime, default=datetime.datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    config_json = Column(JSON, nullable=True)
    endpoints_count = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)
    errors_json = Column(JSON, nullable=True)

    findings = relationship("ScanFinding", back_populates="scan", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Scan(id={self.id}, target='{self.target}', status='{self.status}')>"


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    title = Column(String(500), nullable=False)
    severity = Column(String(20), nullable=False)
    confidence = Column(Integer, default=0)
    url = Column(String(2048), nullable=False)
    check_id = Column(String(100), nullable=False)
    category = Column(String(50), default="general")
    description = Column(Text, default="")
    evidence = Column(Text, default="")
    remediation = Column(Text, default="")
    references_json = Column(JSON, nullable=True)
    raw_headers_json = Column(JSON, nullable=True)
    nuclei_validated = Column(Boolean, default=False)
    nuclei_template_id = Column(String(200), default="")
    metadata_json = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    scan = relationship("Scan", back_populates="findings")

    def __repr__(self) -> str:
        return f"<ScanFinding(id={self.id}, title='{self.title}', severity='{self.severity}')>"
