from __future__ import annotations

import hashlib
from collections.abc import (
    Callable,  # pyright: ignore[reportUnusedImport]
    Iterable,
)
from typing import Protocol

from app.modules.scanning.domain.ports import (
    QuarantineReadPort,
    ScannerAdmission,
    ScannerRelayClient,
    ScanRequest,
)


class RelayIntegrityError(RuntimeError):
    """Raised when the quarantine stream is not the persisted artifact."""


class RelayScanner(ScannerRelayClient, Protocol):
    async def upload(
        self,
        scanner_job_id: str,
        chunks: Iterable[bytes],
        *,
        size: int,
        sha256: str,
    ) -> None: ...


async def relay_quarantine(
    *,
    store: QuarantineReadPort,
    scanner: RelayScanner,
    request: ScanRequest,
    chunk_size: int = 4 * 1024 * 1024,
    on_admitted: Callable[[], None] | None = None,
) -> tuple[ScannerAdmission, str, int]:
    """Admit and relay an opaque quarantine object with fail-closed checks.

    The scanner is admitted before the first byte is read. The source adapter
    owns conditional ETag access; this function only hashes and counts bounded
    chunks while forwarding them. It never joins chunks or writes a file.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    admission = await scanner.admit(request)
    if not admission.accepted or admission.busy:
        return admission, "", 0
    if on_admitted is not None:
        on_admitted()

    digest = hashlib.sha256()
    total = 0

    def checked_chunks(chunks: Iterable[bytes]):
        nonlocal total
        for chunk in chunks:
            if not isinstance(chunk, bytes):
                raise RelayIntegrityError("Quarantine stream returned non-bytes.")
            if len(chunk) > chunk_size:
                raise RelayIntegrityError("Quarantine chunk exceeds configured bound.")
            total += len(chunk)
            if total > request.expected_size:
                raise RelayIntegrityError("Quarantine object exceeds expected size.")
            digest.update(chunk)
            yield chunk

    with store.open_stream(
        storage_key=request.object_key, expected_etag=request.expected_etag
    ) as chunks:
        await scanner.upload(
            admission.scanner_job_id,
            checked_chunks(chunks),
            size=request.expected_size,
            sha256=request.expected_sha256,
        )

    actual = digest.hexdigest()
    if total != request.expected_size:
        raise RelayIntegrityError("Quarantine object size does not match metadata.")
    if actual.lower() != request.expected_sha256.lower():
        raise RelayIntegrityError("Quarantine object checksum does not match metadata.")
    return admission, actual, total
