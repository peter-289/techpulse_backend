"""Storage port: ``app/modules/software_management/domain/ports/storage.py``.

Backwards compatible with the current calls ``save(storage_key=..., source_path=...)``
and ``delete(storage_key=...)``: the new parameters all have defaults.

Two areas exist because the scanner design separates them:

* ``QUARANTINE``: every upload lands here. Only the marketplace writes, and the
  scanner reads. Nothing here is ever served to a user.
* ``PUBLISHED``: a binary is copied here by :meth:`Storage.promote`, and only
  after a verified ``Safe`` scan report. Downloads are served from here.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class StorageArea(StrEnum):
    QUARANTINE = "quarantine"
    PUBLISHED = "published"


class StorageError(Exception):
    """Base class for storage failures. Never carries credentials or endpoints."""


class StorageUnavailableError(StorageError):
    """Transient failure (network, timeout, throttling, 5xx). Safe to retry."""


class StorageConfigurationError(StorageError):
    """Credentials, bucket, or clock problem. Retrying will not help; alert."""


class StorageObjectNotFoundError(StorageError):
    """The object does not exist in the requested area."""


class StorageIntegrityError(StorageError):
    """What was stored does not match what was sent."""


@dataclass(frozen=True, slots=True)
class StoredObject:
    storage_key: str
    size_bytes: int
    etag: str | None
    sha256: str | None  # as recorded at upload time; verify independently before trust


class Storage(Protocol):
    def save(
        self,
        *,
        storage_key: str,
        source_path: Path | str,
        area: StorageArea = StorageArea.QUARANTINE,
        sha256: str | None = None,
    ) -> None:
        """Upload a local file. Overwrites any existing object with the same key."""

    def delete(
        self,
        *,
        storage_key: str,
        area: StorageArea = StorageArea.QUARANTINE,
    ) -> None:
        """Delete an object. Idempotent: deleting a missing key is not an error."""

    def exists(
        self,
        *,
        storage_key: str,
        area: StorageArea = StorageArea.QUARANTINE,
    ) -> bool: ...

    def stat(
        self,
        *,
        storage_key: str,
        area: StorageArea = StorageArea.QUARANTINE,
    ) -> StoredObject:
        """Raise :class:`StorageObjectNotFoundError` if the object is missing."""

    def promote(self, *, storage_key: str) -> None:
        """Copy quarantine -> published, verify, then delete the quarantine copy.

        Idempotent. Call it only after a verified ``Safe`` report whose hash
        matches the stored checksum; the storage layer does not make that decision.
        """

    def presign_download(
        self,
        *,
        storage_key: str,
        filename: str,
    ) -> tuple[str, int]:
        """Return ``(url, expires_in_seconds)`` for a published object.

        Call only after the download policy has authorized the request. Refuses
        to sign anything in quarantine.
        """
