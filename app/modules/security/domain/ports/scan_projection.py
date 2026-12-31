"""Read capabilities the security scan views need, owned by the security context.

R2 forbids a bounded context from importing another context's domain — not
even its ports, unless the reader is a shared adapter or the composition root.
The scan views join two contexts' data (artifact projections from
software_management, scan state from scanning), so the join is expressed as
capability-shaped ports owned here, with the adapters that satisfy them living
in ``app/infrastructure`` (a permitted port reader) or at the composition root.

The entry types are security's own read models, deliberately flat: the views
render dicts, and a projection that only ever becomes a dict should not pretend
to be a domain object.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID


@dataclass(frozen=True, slots=True)
class ArtifactDirectoryEntry:
    """One artifact the viewer may see, as the directory reports it.

    ``version_status`` and ``scan_completed_at`` feed the display-state
    decision: "published" additionally requires a published version, and the
    row reports when the scan actually finished.
    """

    artifact_id: UUID
    software_id: UUID
    software_name: str
    version_id: UUID
    version: str
    filename: str
    size_bytes: int
    sha256: str
    content_type: str | None
    status: str
    scan_status: str
    quarantine_reason: str | None
    version_status: str
    scan_completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


@runtime_checkable
class ArtifactDirectory(Protocol):
    """The artifact projection the scan views list, owner-filtered.

    The directory returns only artifacts the viewer owns; a public package
    owned by someone else is not the viewer's scan record and must not appear
    in these views.
    """

    async def list_artifacts(
        self,
        *,
        viewer_id: UUID,
        limit: int | None,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
    ) -> list[ArtifactDirectoryEntry]: ...

    async def get_artifact(
        self, *, artifact_id: UUID
    ) -> ArtifactDirectoryEntry | None:
        """One artifact by id, owner filter omitted.

        The service calls this only for an administrator reviewing a single
        scan record; every other read goes through ``list_artifacts``, which
        is owner-filtered.
        """
        ...


@dataclass(frozen=True, slots=True)
class ScanStateEntry:
    """The scan state of one artifact, as the scanning context reports it."""

    job_id: UUID
    artifact_id: UUID
    state: str
    verdict: str | None
    vendor: str | None
    report_ref: str | None
    created_at: datetime
    completed_at: datetime | None
    updated_at: datetime


@runtime_checkable
class ScanStateDirectory(Protocol):
    """The latest scan state for artifacts, and for one scan id."""

    async def latest_for_artifacts(
        self, artifact_ids: list[UUID]
    ) -> dict[UUID, ScanStateEntry]: ...

    async def get(self, job_id: UUID) -> ScanStateEntry | None: ...
