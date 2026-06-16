"""Database operations — scan persistence and retrieval."""

from __future__ import annotations

import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from arjun.core.engine import Finding, ScanResult
from arjun.db.models import Base, Scan, ScanFinding


class ScanStore:
    """Manages scan data persistence in SQLite."""

    def __init__(self, db_path: str = "arjun_scans.db"):
        self.db_path = db_path
        self.engine = create_engine(f"sqlite:///{db_path}", echo=False)
        Base.metadata.create_all(self.engine)
        self._auto_migrate()
        self._session_factory = sessionmaker(bind=self.engine)

    def _auto_migrate(self) -> None:
        """Add any missing columns to existing tables.

        SQLAlchemy's create_all only creates NEW tables — it won't add
        columns to tables that already exist. This method inspects each
        model table and ALTERs in any columns the DB is missing.
        """
        inspector = inspect(self.engine)
        for table in Base.metadata.sorted_tables:
            if not inspector.has_table(table.name):
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(table.name)}
            for col in table.columns:
                if col.name not in existing_cols:
                    col_type = col.type.compile(self.engine.dialect)
                    default = ""
                    if col.default is not None:
                        default = f" DEFAULT {col.default.arg!r}"
                    with self.engine.begin() as conn:
                        conn.execute(text(
                            f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col_type}{default}'
                        ))

    def _session(self) -> Session:
        return self._session_factory()

    def save_scan(self, result: ScanResult, config_dict: dict | None = None) -> int:
        """Save a completed scan to the database. Returns the scan ID."""
        with self._session() as session:
            scan = Scan(
                target=result.target,
                status="completed",
                start_time=datetime.datetime.fromtimestamp(result.start_time),
                end_time=datetime.datetime.fromtimestamp(result.end_time),
                config_json=config_dict,
                endpoints_count=len(result.endpoints_discovered),
                findings_count=len(result.findings),
                errors_json=result.errors if result.errors else None,
            )
            session.add(scan)
            session.flush()

            for finding in result.findings:
                sf = ScanFinding(
                    scan_id=scan.id,
                    title=finding.title,
                    severity=finding.severity.value,
                    confidence=finding.confidence,
                    url=finding.url,
                    check_id=finding.check_id,
                    category=finding.category or "general",
                    description=finding.description,
                    evidence=finding.evidence,
                    remediation=finding.remediation,
                    references_json=finding.references if finding.references else None,
                    raw_headers_json=finding.raw_headers if finding.raw_headers else None,
                    nuclei_validated=finding.nuclei_validated,
                    nuclei_template_id=finding.nuclei_template_id,
                    metadata_json=finding.metadata if finding.metadata else None,
                )
                session.add(sf)

            session.commit()
            return scan.id

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        """Retrieve a scan by ID."""
        with self._session() as session:
            scan = session.query(Scan).filter_by(id=scan_id).first()
            if not scan:
                return None
            return {
                "id": scan.id,
                "target": scan.target,
                "status": scan.status,
                "start_time": str(scan.start_time),
                "end_time": str(scan.end_time),
                "endpoints_count": scan.endpoints_count,
                "findings_count": scan.findings_count,
                "errors": scan.errors_json,
                "findings": [
                    {
                        "id": f.id,
                        "title": f.title,
                        "severity": f.severity,
                        "confidence": f.confidence,
                        "url": f.url,
                        "check_id": f.check_id,
                        "category": f.category or "general",
                        "description": f.description,
                        "evidence": f.evidence,
                        "remediation": f.remediation,
                        "nuclei_validated": f.nuclei_validated,
                    }
                    for f in scan.findings
                ],
            }

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        """List recent scans."""
        with self._session() as session:
            scans = (
                session.query(Scan)
                .order_by(Scan.start_time.desc())
                .limit(limit)
                .all()
            )
            return [
                {
                    "id": s.id,
                    "target": s.target,
                    "status": s.status,
                    "start_time": str(s.start_time),
                    "findings_count": s.findings_count,
                }
                for s in scans
            ]
