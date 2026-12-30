from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from app.modules.shared.events import DomainEvent


def utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class SoftwareDomainEvent(DomainEvent):
    """Represents any event that occurrs in the software context."""


@dataclass(frozen=True, slots=True)
class ArtifactStatusChangedEvent(SoftwareDomainEvent):
    """An artifact lifecycle transition committed by the marketplace."""

    software_id: UUID
    version_id: UUID
    artifact_id: UUID
    status: str


@dataclass(frozen=True, slots=True)
class ArtifactAddedToVersion(SoftwareDomainEvent):
    software_id: UUID
    version_id: UUID
    artifact_id: UUID
    filename: str
    storage_key: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ArtifactRemovedFromVersion(SoftwareDomainEvent):
    software_id: UUID
    version_id: UUID
    artifact_id: UUID
    filename: str


# === VERSION EVENTS ===
@dataclass(frozen=True, slots=True)
class VersionPublishedEvent(SoftwareDomainEvent):
    software_id: UUID
    version_id: UUID


@dataclass(frozen=True, slots=True)
class VersionAddedEvent(SoftwareDomainEvent):
    added_at: datetime
    software_id: UUID
    version_id: UUID


@dataclass(frozen=True, slots=True)
class VersionDeprecatedEvent(SoftwareDomainEvent):
    deprecated_at: datetime
    software_id: UUID
    version_id: UUID


@dataclass(frozen=True, slots=True)
class VersionRevokedEvent(SoftwareDomainEvent):
    revoked_at: datetime
    software_id: UUID
    version_id: UUID


@dataclass(frozen=True, slots=True)
class VersionArchivedEvent(SoftwareDomainEvent):
    archived_at: datetime
    software_id: UUID
    version_id: UUID


@dataclass(frozen=True, slots=True)
class VersionRemovedEvent(SoftwareDomainEvent):
    removed_at: datetime
    software_id: UUID
    version_id: UUID


# ==== SOFTWARE EVENTS ====
@dataclass(frozen=True, slots=True)
class SoftwareDownloadedEvent(SoftwareDomainEvent):
    """Software downloaded event"""

    software_id: UUID


@dataclass(frozen=True, slots=True)
class SoftwareAccessPolicyUpdatedEvent(SoftwareDomainEvent):
    """Access policy changed event"""

    software_id: UUID


@dataclass(frozen=True, slots=True)
class SoftwareArchivedEvent(SoftwareDomainEvent):
    """Software archived event."""

    software_id: UUID


@dataclass(frozen=True, slots=True)
class SoftwarePriceUpdatedEvent(SoftwareDomainEvent):
    """Software price updated event."""

    old_price: int
    new_price: int


@dataclass(frozen=True, slots=True)
class SoftwareRenamedEvent(SoftwareDomainEvent):
    """Software rename event"""

    new_name: str
    old_name: str


@dataclass(frozen=True, slots=True)
class SoftwareDescriptionUpdatedEvent(SoftwareDomainEvent):
    """Software description changed event."""

    old_description: str
    new_description: str


@dataclass(frozen=True, slots=True)
class SoftwareDeletedEvent(SoftwareDomainEvent):
    """Software deleted event"""

    deleted_at: datetime


@dataclass(frozen=True, slots=True)
class SoftwareVisibilityUpdatedEvent(SoftwareDomainEvent):
    """Software visibility changed event"""

    old_visibility: str
    new_visibility: str


@dataclass(frozen=True, slots=True)
class SoftwarePublishedEvent(SoftwareDomainEvent):
    """Software published event"""

    published_at: datetime


@dataclass(frozen=True, slots=True)
class SoftwareRestoredEvent(SoftwareDomainEvent):
    """Software restored."""

    software_id: UUID


def version_published(software_id: UUID, version_id: UUID) -> VersionPublishedEvent:
    return VersionPublishedEvent(
        occurred_at=utc_now(),
        software_id=software_id,
        version_id=version_id,
        aggregate_id=software_id,
    )
