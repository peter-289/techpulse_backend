from __future__ import annotations

from typing import Protocol, runtime_checkable
from uuid import UUID


@runtime_checkable
class ScanJobQueue(Protocol):
    """The capability this context asks of the scanning context.

    The upload path's only scan-related obligation is "queue this stored
    object for a verdict"; the job's shape, state machine and delivery are the
    scanning context's business. The method is deliberately primitive-shaped —
    identifiers, a storage key, hashes — so neither context imports the other's
    domain (R2): this port names no scanning type, and the scanning side's
    intake names no software-management type.

    ``expected_etag`` is whatever the quarantine adapter reports for the
    stored object (``None`` where it has no ETags); the relay pins its reads
    to it so the bytes scanned are the bytes stored.
    """

    async def enqueue(
        self,
        *,
        artifact_id: UUID,
        version_id: UUID,
        software_id: UUID,
        object_key: str,
        expected_sha256: str,
        expected_size: int,
        expected_etag: str | None,
        declared_filename: str,
    ) -> None: ...
