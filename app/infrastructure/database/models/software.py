from datetime import datetime
from typing import Optional, TYPE_CHECKING
from uuid import UUID

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import UUID as PGUUID

from app.modules.shared.enums import AccessPolicy, SoftwareVisibility, VersionStatus, SoftwareStatus


from app.infrastructure.database.db_setup import Base

if TYPE_CHECKING:
    from app.infrastructure.database.models.user import User
    from app.infrastructure.database.models.category import CategoryModel

class SoftwareModel(Base):
    __tablename__ = "sms_softwares"
    __table_args__ = (
        UniqueConstraint("owner_id", "name", name="uq_sms_software_owner_name"),
        # NB: owner_id is indexed via `index=True` on the column below. Declaring
        # an explicit Index for it here as well produced two Index objects with
        # the same name, which made create_all/autogenerate emit the same DDL
        # twice and fail with "index ... already exists".
        Index("ix_sms_softwares_created_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    # Category uses UUID primary keys; store as native PG UUID type when available
    category_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), ForeignKey("categories.id", ondelete="SET NULL"), nullable=True)
   
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[SoftwareStatus] = mapped_column(String(16), nullable=False, default=SoftwareStatus.ACTIVE)
    visibility: Mapped[SoftwareVisibility] = mapped_column(String(16), nullable=False, default=SoftwareVisibility.PRIVATE)

    # Pricing will be intergrated here if need be.
    price_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="USD")
    
    access_policy: Mapped[AccessPolicy] = mapped_column(String(32), nullable=False, default=AccessPolicy.FREE)
    row_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    download_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by: Mapped[str | None] = mapped_column(String(36), nullable=True)

    versions: Mapped[list["SoftwareVersionModel"]] = relationship(
        back_populates="software",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="SoftwareVersionModel.created_at.desc()",
    )

    # Relationship to the owning user (application user)
    owner: Mapped["User"] = relationship("User", back_populates="softwares", lazy="selectin")

    # Category relationship (optional)
    category: Mapped[Optional["CategoryModel"]] = relationship(back_populates="software", lazy="selectin")


class SoftwareArtifactModel(Base):
    __tablename__ = "sms_artifacts"
    __table_args__ = (
        UniqueConstraint("storage_key"),
        Index("ix_sms_artifacts_file_hash", "file_hash"),
        Index("ix_sms_artifacts_scan_job_id", "scan_job_id"),
        # version_id is indexed via `index=True` on the column below; declaring
        # an explicit Index here too duplicated the index name and broke DDL.
        Index("ix_sms_artifacts_version_id_status", "version_id", "status"),
        Index("ix_sms_artifacts_created_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    # `index=True` produces ix_sms_artifacts_version_id, which already exists in
    # the database (see 3c7d9f4b2d91). Do not also declare it in __table_args__
    # or the index name is registered twice and DDL fails.
    version_id: Mapped[str] = mapped_column(
        ForeignKey("sms_versions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(255), nullable=False)
    file_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    quarantine_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan_provider: Mapped[str | None] = mapped_column(String(100), nullable=True)
    scan_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    scan_completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    scan_job_id: Mapped[UUID | None] = mapped_column(
        PGUUID(as_uuid=True), nullable=True
    )
    promoted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    version: Mapped["SoftwareVersionModel"] = relationship(back_populates="artifacts", lazy="selectin")
    scan_reports: Mapped[list["SecurityScanReportModel"]] = relationship(
        back_populates="artifact",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="SecurityScanReportModel.requested_at.desc()",
    )


class SoftwareVersionModel(Base):
    __tablename__ = "sms_versions"
    __table_args__ = (
        UniqueConstraint("software_id", "version", name="uq_sms_versions_software_version"),
        Index("ix_sms_versions_software_id", "software_id"),
        Index("ix_sms_versions_created_at", "created_at"),
        Index("ix_sms_versions_software_id_version", "software_id", "version"),
        Index("ix_sms_versions_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    software_id: Mapped[str] = mapped_column(
        ForeignKey("sms_softwares.id", ondelete="CASCADE"),
        nullable=False,
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    release_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    visibility: Mapped[SoftwareVisibility] = mapped_column(String(16), nullable=False, default=SoftwareVisibility.PRIVATE)
    download_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=VersionStatus.DRAFT)
    lock_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deprecated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


    software: Mapped[SoftwareModel] = relationship(back_populates="versions", lazy="selectin")
    artifacts: Mapped[list[SoftwareArtifactModel]] = relationship(
        back_populates="version",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="SoftwareArtifactModel.created_at.asc()",
    )
