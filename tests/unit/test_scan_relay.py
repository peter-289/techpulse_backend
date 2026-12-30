import hashlib
from contextlib import contextmanager
from uuid import uuid4

import pytest

from app.modules.scanning.application.relay import RelayIntegrityError, relay_quarantine
from app.modules.scanning.domain.ports import ScanRequest
from app.modules.scanning.infrastructure.fake_scanner import FakeScannerClient


class MemoryQuarantine:
    def __init__(self, chunks, etag=None):
        self.chunks = chunks
        self.etag = etag

    @contextmanager
    def open_stream(self, *, storage_key, expected_etag=None):
        if expected_etag != self.etag:
            raise RuntimeError("conditional read failed")
        yield iter(self.chunks)


def request(content: bytes) -> ScanRequest:
    return ScanRequest(
        submission_id=uuid4(),
        object_key="quarantine/a",
        expected_sha256=hashlib.sha256(content).hexdigest(),
        expected_size=len(content),
        expected_etag="etag-1",
        platform="linux",
        declared_filename="a.bin",
        priority=0,
        idempotency_key="artifact:1",
    )


@pytest.mark.asyncio
async def test_relay_is_bounded_and_hashes_in_flight() -> None:
    content = b"abcd"
    scanner = FakeScannerClient()
    admission, digest, size = await relay_quarantine(
        store=MemoryQuarantine([b"ab", b"cd"], "etag-1"),
        scanner=scanner,
        request=request(content),
        chunk_size=2,
    )
    assert admission.accepted
    assert digest == hashlib.sha256(content).hexdigest()
    assert size == len(content)


@pytest.mark.asyncio
async def test_relay_fails_closed_on_size_mismatch() -> None:
    scanner = FakeScannerClient()
    with pytest.raises(RelayIntegrityError):
        await relay_quarantine(
            store=MemoryQuarantine([b"abc"], "etag-1"),
            scanner=scanner,
            request=request(b"abcd"),
        )


@pytest.mark.asyncio
async def test_busy_admission_does_not_read_quarantine() -> None:
    scanner = FakeScannerClient(capacity=0)

    class ExplodingStore:
        def open_stream(self, **kwargs):
            raise AssertionError("busy admission must not read bytes")

    admission, _, _ = await relay_quarantine(
        store=ExplodingStore(), scanner=scanner, request=request(b"abcd")
    )
    assert admission.busy
