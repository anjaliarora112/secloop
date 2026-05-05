"""Database persistence layer using SQLAlchemy async."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from sqlalchemy import Column, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

logger = logging.getLogger(__name__)

Base = declarative_base()


class FindingRecord(Base):  # type: ignore[misc]
    __tablename__ = "findings"

    id = Column(String(24), primary_key=True)
    vulnerability_class = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    file_path = Column(String(500), nullable=False)
    start_line = Column(Integer, default=0)
    end_line = Column(Integer, default=0)
    message = Column(Text, default="")
    confidence = Column(Float, default=0.5)
    evidence_json = Column(Text, default="{}")
    taint_flow_json = Column(Text, default="")
    created_at = Column(Float, default=time.time)
    session_id = Column(String(24), index=True)


class TriageRecord(Base):  # type: ignore[misc]
    __tablename__ = "triage_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(String(24), nullable=False, index=True)
    decision = Column(String(20), nullable=False)
    engineer = Column(String(100), default="")
    notes = Column(Text, default="")
    created_at = Column(Float, default=time.time)


class SessionRecord(Base):  # type: ignore[misc]
    __tablename__ = "sessions"

    id = Column(String(24), primary_key=True)
    project_root = Column(String(500), nullable=False)
    started_at = Column(Float, default=time.time)
    completed_at = Column(Float, nullable=True)
    iteration_count = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    coverage_rate = Column(Float, default=0.0)
    metadata_json = Column(Text, default="{}")


class PatternWeightRecord(Base):  # type: ignore[misc]
    __tablename__ = "pattern_weights"

    pattern_key = Column(String(200), primary_key=True)
    weight = Column(Float, default=1.0)
    true_positive_count = Column(Integer, default=0)
    false_positive_count = Column(Integer, default=0)
    total_triage_count = Column(Integer, default=0)
    updated_at = Column(Float, default=time.time)


class SecLoopDB:
    """Synchronous database interface for SecLoop persistence."""

    def __init__(self, db_url: str = "sqlite:///.secloop/secloop.db") -> None:
        clean_url = db_url.replace("sqlite+aiosqlite://", "sqlite://")
        db_path = clean_url.replace("sqlite:///", "")
        if db_path and db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)

        self.engine = create_engine(clean_url, echo=False)
        Base.metadata.create_all(self.engine)
        self._session_factory = sessionmaker(bind=self.engine)

    def save_finding(self, finding_data: dict[str, Any], session_id: str = "") -> None:
        with self._session_factory() as session:
            record = FindingRecord(
                id=finding_data.get("id", ""),
                vulnerability_class=finding_data.get("vulnerability_class", ""),
                severity=finding_data.get("severity", "medium"),
                file_path=finding_data.get("file_path", ""),
                start_line=finding_data.get("start_line", 0),
                end_line=finding_data.get("end_line", 0),
                message=finding_data.get("message", ""),
                confidence=finding_data.get("confidence", 0.5),
                evidence_json=json.dumps(finding_data.get("evidence", {}), default=str),
                session_id=session_id,
                created_at=time.time(),
            )
            session.merge(record)
            session.commit()

    def save_triage(
        self, finding_id: str, decision: str, engineer: str = "", notes: str = ""
    ) -> None:
        with self._session_factory() as session:
            record = TriageRecord(
                finding_id=finding_id,
                decision=decision,
                engineer=engineer,
                notes=notes,
                created_at=time.time(),
            )
            session.add(record)
            session.commit()

    def save_session(self, session_data: dict[str, Any]) -> None:
        with self._session_factory() as session:
            record = SessionRecord(
                id=session_data.get("id", ""),
                project_root=session_data.get("project_root", ""),
                started_at=session_data.get("started_at", time.time()),
                iteration_count=session_data.get("iteration_count", 0),
                total_findings=session_data.get("total_findings", 0),
                coverage_rate=session_data.get("coverage_rate", 0.0),
                metadata_json=json.dumps(session_data.get("metadata", {}), default=str),
            )
            session.merge(record)
            session.commit()

    def get_findings(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            query = session.query(FindingRecord)
            if session_id:
                query = query.filter(FindingRecord.session_id == session_id)
            return [
                {
                    "id": r.id,
                    "vulnerability_class": r.vulnerability_class,
                    "severity": r.severity,
                    "file_path": r.file_path,
                    "start_line": r.start_line,
                    "message": r.message,
                    "confidence": r.confidence,
                }
                for r in query.all()
            ]

    def get_pattern_weights(self) -> dict[str, float]:
        with self._session_factory() as session:
            records = session.query(PatternWeightRecord).all()
            return {r.pattern_key: r.weight for r in records}

    def save_pattern_weight(
        self, pattern_key: str, weight: float, tp: int = 0, fp: int = 0
    ) -> None:
        with self._session_factory() as session:
            record = PatternWeightRecord(
                pattern_key=pattern_key,
                weight=weight,
                true_positive_count=tp,
                false_positive_count=fp,
                updated_at=time.time(),
            )
            session.merge(record)
            session.commit()

    def close(self) -> None:
        self.engine.dispose()
