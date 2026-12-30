from __future__ import annotations

from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol, runtime_checkable

from app.modules.software_management.domain.ports.download_signer import (
    SignedDownloadUrl,
)


class StorageError(Exception):
    """Base exception for storage adapter failures.

    Adapters must raise these, not their own private exception types, so that
    callers can map a storage failure onto an HTTP response without importing
    an adapter. See ``app/exceptions/handlers.py``.
    """


class StorageUnavailableError(StorageError):
    """Raised when the storage backend is unreachable or misconfigured."""


class StorageWriteError(StorageError):
    """Raised when persisting an artifact fails."""


class StorageReadError(StorageError):
    """Raised when reading an artifact fails."""


class StorageFileNotFoundError(StorageError):
    """Raised when an artifact cannot be located."""


class StorageSecurityError(StorageError):
    """Raised for malformed storage keys or path traversal attempts."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    """Metadata recorded for an object saved to quarantine."""

    storage_key: str
    size_bytes: int
    etag: str | None
    sha256: str | None


@runtime_checkable
class QuarantineStore(Protocol):
    """Storage boundary for newly uploaded, not-yet-published artifacts.

    Every upload lands here. Only the marketplace writes to it and the scanner
    reads from it; nothing in it is ever served to a user. The object leaves
    this area only through :class:`ArtifactPromoter`, after a verified Safe
    scan report.
    """

    def save(
        self, *, storage_key: str, source_path: Path, sha256: str
    ) -> StoredObject: ...

    def save_stream(
        self,
        *,
        storage_key: str,
        source: BinaryIO,
        max_size_bytes: int,
    ) -> StoredObject:
        """Persist an opaque stream directly to quarantine.

        The adapter owns bounded reads, hashing, size enforcement, and cleanup
        of a partial object; the caller never holds the whole artifact.
        """

    def stat(self, *, storage_key: str) -> StoredObject: ...

    def exists(self, *, storage_key: str) -> bool: ...

    def delete(self, *, storage_key: str) -> None: ...

    def open_stream(
        self, *, storage_key: str, expected_etag: str | None = None
    ) -> AbstractContextManager[Iterable[bytes]]:
        """Read opaque bytes in bounded chunks, optionally pinned to an ETag."""


@runtime_checkable
class ArtifactPromoter(Protocol):
    """Boundary for the only operation that moves an artifact to publication.

    The promoter verifies the quarantine object against the scan's expected
    checksum (and ETag, when the adapter provides one) before copying it to
    the published area, verifies the copy, and only then drops the quarantine
    original. It is called exclusively from the verified-verdict workflow; no
    API route may perform a promotion.
    """

    def promote(
        self,
        *,
        storage_key: str,
        expected_sha256: str,
        expected_etag: str | None,
    ) -> None: ...


@runtime_checkable
class PublishedStore(Protocol):
    """Read boundary over published artifacts.

    Downloads are served from here and from nowhere else: an object reaches
    this area only through :class:`ArtifactPromoter` after a verified Safe
    report. Writes are limited to deletion, which is how a revoked or deleted
    artifact stops being served.
    """

    def exists(self, *, storage_key: str) -> bool: ...

    def delete(self, *, storage_key: str) -> None: ...

    def open(self, *, storage_key: str) -> BinaryIO:
        """Open a published object for streaming download.

        Returns a readable, closable handle; the caller streams it in bounded
        chunks and closes it, so the whole object is never held in memory.
        Quarantine is deliberately not reachable through this port.
        """

    def presign_download(
        self, *, storage_key: str, filename: str
    ) -> SignedDownloadUrl: ...
