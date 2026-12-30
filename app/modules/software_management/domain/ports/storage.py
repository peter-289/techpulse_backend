from __future__ import annotations

from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import StrEnum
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


class StorageArea(StrEnum):
    """Legacy adapter selector retained while callers migrate to split ports."""

    QUARANTINE = "quarantine"
    PUBLISHED = "published"


@dataclass(frozen=True, slots=True)
class StoredObject:
    """Metadata recorded for an object saved to quarantine."""

    storage_key: str
    size_bytes: int
    etag: str | None
    sha256: str | None


@runtime_checkable
class QuarantineStore(Protocol):
    """Storage boundary for newly uploaded, not-yet-published artifacts."""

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
        """Persist an opaque stream directly to quarantine."""
        ...

    def stat(self, *, storage_key: str) -> StoredObject: ...

    def exists(self, *, storage_key: str) -> bool: ...

    def delete(self, *, storage_key: str) -> None: ...

    def open_stream(
        self, *, storage_key: str, expected_etag: str | None = None
    ) -> AbstractContextManager[Iterable[bytes]]:
        """Read opaque bytes in bounded chunks, optionally pinned to an ETag."""
        ...


@runtime_checkable
class ArtifactPromoter(Protocol):
    """Boundary for the only operation that moves an artifact to publication."""

    def promote(
        self,
        *,
        storage_key: str,
        expected_sha256: str,
        expected_etag: str | None,
    ) -> None: ...


@runtime_checkable
class PublishedStore(Protocol):
    """Read-only-for-downloads boundary over published artifacts."""

    def exists(self, *, storage_key: str) -> bool: ...

    def delete(self, *, storage_key: str) -> None: ...

    def presign_download(
        self, *, storage_key: str, filename: str
    ) -> SignedDownloadUrl: ...


@runtime_checkable
class Storage(Protocol):
    """Abstract binary artifact storage.

    Implementations provide persistence for software artifacts
    regardless of the underlying storage backend.
    """

    def save(self, *, storage_key: str, source_path: Path) -> None:
        """Persist a file."""
        ...

    def save_stream(
        self,
        *,
        storage_key: str,
        source: BinaryIO,
        max_size_bytes: int,
    ) -> StoredObject:
        """Persist an opaque request stream without an application temp file."""
        ...

    def open(self, *, storage_key: str) -> BinaryIO:
        """Open an artifact for reading."""
        ...

    def delete(self, *, storage_key: str) -> None:
        """Delete an artifact."""
        ...

    def exists(self, *, storage_key: str) -> bool:
        """Determine whether an artifact exists."""
        ...
