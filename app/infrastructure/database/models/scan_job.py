from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Index, Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database.db_setup import Base


class ScanJobModel(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        Index("ix_scan_jobs_state_next_poll", "state", "next_poll_at"),
        Index("ix_scan_jobs_claimable", "state", "next_attempt_at", "lease_expires_at"),
        Index("ix_scan_jobs_vendor_state", "vendor", "state"),
        Index("ix_scan_jobs_artifact_id", "artifact_id"),
        # One active (queued/transferring/scanning) job per artifact. Created by
        # migration c8d4e6f8a1b2; declared here so autogenerate/check see it and
        # never emit a drop/recreate for an index that already exists. The
        # partial predicate is declared per dialect so SQLite (used by tests)
        # also builds a *partial* unique index; without sqlite_where the
        # predicate would be dropped and every second job rejected.
        Index(
            "uq_scan_jobs_one_active_artifact",
            "artifact_id",
            unique=True,
            postgresql_where=text("state IN ('queued', 'transferring', 'scanning')"),
            sqlite_where=text("state IN ('queued', 'transferring', 'scanning')"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    artifact_id: Mapped[str] = mapped_column(String(36), nullable=False)
    version_id: Mapped[str] = mapped_column(String(36), nullable=False)
    software_id: Mapped[str] = mapped_column(String(36), nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    scanner_job_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    expected_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    expected_size: Mapped[int] = mapped_column(Integer, nullable=False)
    expected_etag: Mapped[str | None] = mapped_column(String(255), nullable=True)
    platform: Mapped[str] = mapped_column(String(64), nullable=False)
    declared_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_polled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_poll_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verdict: Mapped[str | None] = mapped_column(String(20), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    report_ref: Mapped[str | None] = mapped_column(String(512), nullable=True)
    report_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scanner_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    rules_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    promoted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    vendor: Mapped[str] = mapped_column(String(100), nullable=False, default="default")
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    transfer_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    lease_owner: Mapped[str | None] = mapped_column(String(255))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    relayed_sha256: Mapped[str | None] = mapped_column(String(64))
    relayed_size: Mapped[int | None] = mapped_column(BigInteger)
