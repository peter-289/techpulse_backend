from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from app.infrastructure.database.db_setup import Base


class DownloadEventModel(Base):
    """One successful discovery of a downloadable artifact.

    The row is written in the same transaction as the software and version
    download counters, so a failed or denied request records neither. There is
    deliberately no user, IP, or request metadata: this table answers "how many
    downloads per software per UTC day", not "who downloaded what".
    """

    __tablename__ = "download_events"
    __table_args__ = (
        Index("ix_download_events_software_occurred", "software_id", "occurred_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    software_id: Mapped[str] = mapped_column(
        ForeignKey("sms_softwares.id", ondelete="CASCADE"),
        nullable=False,
    )
    version_id: Mapped[str | None] = mapped_column(
        ForeignKey("sms_versions.id", ondelete="SET NULL"),
        nullable=True,
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
