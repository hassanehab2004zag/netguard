"""SQLite storage for audit history."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Float, ForeignKey, String, create_engine, select
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    selectinload,
)

from ..compliance.models import DeviceReport


class Base(DeclarativeBase):
    """SQLAlchemy base."""


class AuditRun(Base):
    """One audit pass over all devices."""

    __tablename__ = "audit_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(default=lambda: datetime.now(UTC).replace(tzinfo=None))
    overall_score: Mapped[float] = mapped_column(Float)
    devices: Mapped[list[DeviceScore]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class DeviceScore(Base):
    """One device's score within a run."""

    __tablename__ = "device_scores"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("audit_runs.id"), index=True)
    device: Mapped[str] = mapped_column(String(128), index=True)
    vendor: Mapped[str] = mapped_column(String(64))
    score: Mapped[float] = mapped_column(Float)
    run: Mapped[AuditRun] = relationship(back_populates="devices")
    failed_rules: Mapped[list[FailedRule]] = relationship(
        back_populates="score", cascade="all, delete-orphan"
    )


class FailedRule(Base):
    """One failed rule within a device score."""

    __tablename__ = "failed_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    score_id: Mapped[int] = mapped_column(ForeignKey("device_scores.id"))
    rule_id: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16))
    detail: Mapped[str | None] = mapped_column(String(512), nullable=True)
    remediation: Mapped[str] = mapped_column(String(512))
    title_ar: Mapped[str | None] = mapped_column(String(512), nullable=True)
    remediation_ar: Mapped[str | None] = mapped_column(String(512), nullable=True)
    score: Mapped[DeviceScore] = relationship(back_populates="failed_rules")


class Store:
    """Small repository over the audit tables."""

    def __init__(self, path: str | Path) -> None:
        self.engine = create_engine(f"sqlite:///{path}")
        Base.metadata.create_all(self.engine)

    def record_audit(self, reports: list[DeviceReport], overall: float) -> int:
        """Persist one audit run; returns its id."""
        with Session(self.engine) as session:
            run = AuditRun(overall_score=overall)
            for report in reports:
                score = DeviceScore(
                    device=report.device, vendor=report.vendor, score=report.score
                )
                score.failed_rules = [
                    FailedRule(
                        rule_id=r.rule_id,
                        title=r.title,
                        severity=str(r.severity),
                        detail=r.detail,
                        remediation=r.remediation,
                        title_ar=r.title_ar,
                        remediation_ar=r.remediation_ar,
                    )
                    for r in report.failed
                ]
                run.devices.append(score)
            session.add(run)
            session.commit()
            return run.id

    def latest_payload(self) -> dict:
        """The newest run as plain data (safe to use after the session closes)."""
        with Session(self.engine) as session:
            run = session.scalars(
                select(AuditRun)
                .order_by(AuditRun.id.desc())
                .options(
                    selectinload(AuditRun.devices).selectinload(DeviceScore.failed_rules)
                )
            ).first()
            if run is None:
                return {"run": None, "devices": []}
            return {
                "run": {
                    "id": run.id,
                    "ts": run.ts.isoformat(timespec="seconds"),
                    "overall_score": run.overall_score,
                },
                "devices": [
                    {
                        "device": d.device,
                        "vendor": d.vendor,
                        "score": d.score,
                        "status": (
                            "green" if d.score >= 90
                            else "yellow" if d.score >= 70
                            else "red"
                        ),
                        "failed": [
                            {
                                "rule_id": f.rule_id,
                                "title": f.title,
                                "severity": f.severity,
                                "detail": f.detail,
                                "remediation": f.remediation,
                                "title_ar": f.title_ar,
                                "remediation_ar": f.remediation_ar,
                            }
                            for f in d.failed_rules
                        ],
                    }
                    for d in run.devices
                ],
            }

    def device_history(self, device: str, limit: int = 50) -> list[tuple[str, float]]:
        """(timestamp, score) oldest-first for charting."""
        with Session(self.engine) as session:
            rows = session.execute(
                select(AuditRun.ts, DeviceScore.score)
                .join(DeviceScore)
                .where(DeviceScore.device == device)
                .order_by(AuditRun.id.desc())
                .limit(limit)
            ).all()
            return [(ts.isoformat(timespec="seconds"), score) for ts, score in reversed(rows)]
