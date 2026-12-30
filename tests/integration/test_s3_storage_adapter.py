"""The S3 adapter, against a mocked S3.

The adapter is the only artifact-storage backend (ADR 0041), and until now it
had no tests at all. These run it against `moto`'s in-process S3 — real boto3
semantics, no Docker, so CI stays as it is — and pin the behaviours the
marketplace's safety argument rests on:

* **integrity** — checksums recorded at upload, size verified after every
  write, promotion refused when the quarantined object does not match the
  scan, and the promotion idempotent across a crash;
* **isolation** — quarantine is not readable through the download port and
  downloads are not readable through the quarantine port; presigning only
  ever signs the published bucket;
* **translation** — boto failures become the port's error classes with
  fixed messages: no endpoint, credential or key ever reaches a caller;
* **bounds** — oversized streams are refused mid-read and leave nothing
  behind, and multipart transfers work end to end.

A second section stands up a *lying* client — a server that reports a size
that does not match what was sent. Those guards cannot be provoked against an
honest mock (the server always tells the truth about what it stored), and they
are exactly the failures the adapter was written to survive: a truncated
upload, a silently wrong copy, a network that dies mid-request.

The test endpoint is registered with moto through ``MOTO_S3_CUSTOM_ENDPOINTS``
before any client is built: moto only intercepts endpoints it recognises, and
an unrecognised host would let a request reach the network — which is the one
thing a mocked test must never be able to do.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
from botocore.exceptions import EndpointConnectionError
from moto import mock_aws

# Registered before any client exists: moto routes known/custom endpoints to
# its in-process backend and passes everything else through to the network.
# The value mimics the compose network so the tests exercise the same shape of
# URL the application uses.
_TEST_ENDPOINT = "http://rustfs.test:9000"
_existing = os.environ.get("MOTO_S3_CUSTOM_ENDPOINTS", "")
if _TEST_ENDPOINT not in _existing.split(","):
    os.environ["MOTO_S3_CUSTOM_ENDPOINTS"] = (
        f"{_existing},{_TEST_ENDPOINT}" if _existing else _TEST_ENDPOINT
    )

from app.infrastructure.storage.s3_storage import (  # noqa: E402
    S3ArtifactPromoter,
    S3PublishedStore,
    S3QuarantineStore,
    S3Storage,
    S3StorageConfig,
)
from app.modules.software_management.domain.ports.storage import (  # noqa: E402
    StorageError,
    StorageFileNotFoundError,
    StorageUnavailableError,
    StorageWriteError,
)

QUARANTINE_BUCKET = "techpulse-test-quarantine"
PUBLISHED_BUCKET = "techpulse-test-published"
ENDPOINT = _TEST_ENDPOINT
ACCESS_KEY = "techpulse-test"
SECRET_KEY = "techpulse-test-secret"

# The production key shape: software/{sid}/versions/{vid}/{aid}.
VALID_KEY = (
    "software/2f0cdb03-b4a2-410b-b10b-ecc856cfaa41"
    "/versions/64999d7d-a276-4050-8bcc-dbb729b3a5fb"
    "/7f26ed36-3bad-4ecc-a961-cbcd60ee080d"
)


def _config(**overrides) -> S3StorageConfig:
    base = dict(
        endpoint_url=ENDPOINT,
        access_key_id=ACCESS_KEY,
        secret_access_key=SECRET_KEY,
        bucket_quarantine=QUARANTINE_BUCKET,
        bucket_published=PUBLISHED_BUCKET,
        allow_bucket_creation=True,
    )
    base.update(overrides)
    return S3StorageConfig(**base)


def _sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def storage():
    """A configured adapter with both buckets created, inside a moto mock."""
    with mock_aws():
        adapter = S3Storage(_config())
        adapter.ensure_buckets()
        yield adapter


@pytest.fixture
def quarantine(storage) -> S3QuarantineStore:
    return S3QuarantineStore(storage)


@pytest.fixture
def published(storage) -> S3PublishedStore:
    return S3PublishedStore(storage)


@pytest.fixture
def promoter(storage) -> S3ArtifactPromoter:
    return S3ArtifactPromoter(storage)


def _stored(quarantine: S3QuarantineStore, key: str, data: bytes):
    return quarantine.save_stream(
        storage_key=key, source=io.BytesIO(data), max_size_bytes=len(data) + 1024
    )


# ---------------------------------------------------------------------------
# Configuration


class TestConfigValidation:
    """The config refuses the shapes that would fail opaquely at runtime."""

    def test_both_areas_may_not_share_a_bucket(self) -> None:
        with pytest.raises(StorageUnavailableError, match="must differ"):
            _config(bucket_published=QUARANTINE_BUCKET)

    @pytest.mark.parametrize("url", ["ftp://host", "not-a-url", "http://"])
    def test_endpoint_must_be_an_http_url(self, url: str) -> None:
        with pytest.raises(StorageUnavailableError):
            _config(endpoint_url=url)

    def test_production_requires_https(self) -> None:
        with pytest.raises(StorageUnavailableError, match="https"):
            _config(require_tls=True)

    def test_tls_verification_cannot_be_disabled_when_required(self) -> None:
        # An https endpoint clears the scheme check, so the TLS-verification
        # refusal is the one that fires.
        with pytest.raises(StorageUnavailableError, match="TLS verification"):
            _config(
                endpoint_url="https://rustfs.test:9000",
                require_tls=True,
                verify_tls=False,
            )

    def test_invalid_addressing_style_is_refused(self) -> None:
        with pytest.raises(StorageUnavailableError, match="addressing"):
            _config(addressing_style="dns")

    def test_multipart_chunk_must_meet_the_s3_minimum(self) -> None:
        with pytest.raises(StorageWriteError, match="5 MiB"):
            _config(multipart_chunk=1024 * 1024)

    @pytest.mark.parametrize("ttl", [0, 901])
    def test_presign_ttl_must_be_within_the_s3_window(self, ttl: int) -> None:
        with pytest.raises(StorageUnavailableError, match="Presign TTL"):
            _config(presign_ttl_seconds=ttl)

    def test_auto_created_buckets_and_tls_are_mutually_exclusive(self) -> None:
        with pytest.raises(StorageUnavailableError):
            _config(require_tls=True, allow_bucket_creation=True)

    def test_from_settings_maps_the_environment(self) -> None:
        settings = SimpleNamespace(
            S3_ENDPOINT_URL=ENDPOINT,
            S3_PUBLIC_ENDPOINT_URL="",
            S3_ACCESS_KEY_ID=ACCESS_KEY,
            S3_SECRET_ACCESS_KEY=SECRET_KEY,
            S3_BUCKET_QUARANTINE=QUARANTINE_BUCKET,
            S3_BUCKET_PUBLISHED=PUBLISHED_BUCKET,
            S3_REGION="us-east-1",
            S3_ADDRESSING_STYLE="path",
            S3_VERIFY_TLS=True,
            S3_SERVER_SIDE_ENCRYPTION=None,
            S3_CONNECT_TIMEOUT=5.0,
            S3_READ_TIMEOUT=60.0,
            S3_MAX_ATTEMPTS=4,
            S3_MAX_POOL_CONNECTIONS=20,
            S3_MULTIPART_THRESHOLD_MB=64,
            S3_MULTIPART_CHUNK_MB=16,
            S3_TRANSFER_CONCURRENCY=4,
            S3_PRESIGN_TTL_SECONDS=120,
            is_production=False,
            S3_AUTO_CREATE_BUCKETS=True,
        )
        config = S3StorageConfig.from_settings(settings)
        assert config.endpoint_url == ENDPOINT
        assert config.public_endpoint_url is None  # empty string means unset
        assert config.allow_bucket_creation is True
        assert config.require_tls is False  # not production
        assert config.multipart_threshold == 64 * 1024 * 1024

    def test_from_settings_requires_https_in_production(self) -> None:
        settings = SimpleNamespace(
            S3_ENDPOINT_URL=ENDPOINT,
            S3_PUBLIC_ENDPOINT_URL=None,
            S3_ACCESS_KEY_ID=ACCESS_KEY,
            S3_SECRET_ACCESS_KEY=SECRET_KEY,
            S3_BUCKET_QUARANTINE=QUARANTINE_BUCKET,
            S3_BUCKET_PUBLISHED=PUBLISHED_BUCKET,
            S3_REGION="us-east-1",
            S3_ADDRESSING_STYLE="path",
            S3_VERIFY_TLS=True,
            S3_SERVER_SIDE_ENCRYPTION=None,
            S3_CONNECT_TIMEOUT=5.0,
            S3_READ_TIMEOUT=60.0,
            S3_MAX_ATTEMPTS=4,
            S3_MAX_POOL_CONNECTIONS=20,
            S3_MULTIPART_THRESHOLD_MB=64,
            S3_MULTIPART_CHUNK_MB=16,
            S3_TRANSFER_CONCURRENCY=4,
            S3_PRESIGN_TTL_SECONDS=120,
            is_production=True,
            S3_AUTO_CREATE_BUCKETS=False,
        )
        with pytest.raises(StorageUnavailableError, match="https"):
            S3StorageConfig.from_settings(settings)

    def test_worker_settings_never_carry_the_public_endpoint_or_bucket_creation(
        self,
    ) -> None:
        settings = SimpleNamespace(
            S3_ENDPOINT_URL=ENDPOINT,
            S3_ACCESS_KEY_ID="worker-key",
            S3_SECRET_ACCESS_KEY="worker-secret",
            S3_WORKER_ACCESS_KEY_ID="worker-key",
            S3_WORKER_SECRET_ACCESS_KEY="worker-secret",
            S3_BUCKET_QUARANTINE=QUARANTINE_BUCKET,
            S3_BUCKET_PUBLISHED=PUBLISHED_BUCKET,
            S3_REGION="us-east-1",
            S3_ADDRESSING_STYLE="path",
            S3_VERIFY_TLS=True,
            S3_SERVER_SIDE_ENCRYPTION=None,
            S3_CONNECT_TIMEOUT=5.0,
            S3_READ_TIMEOUT=60.0,
            S3_MAX_ATTEMPTS=4,
            S3_MAX_POOL_CONNECTIONS=20,
            S3_MULTIPART_THRESHOLD_MB=64,
            S3_MULTIPART_CHUNK_MB=16,
            S3_TRANSFER_CONCURRENCY=8,
            S3_PRESIGN_TTL_SECONDS=120,
            is_production=False,
        )
        config = S3StorageConfig.from_worker_settings(settings)
        assert config.access_key_id == "worker-key"
        assert config.public_endpoint_url is None
        assert config.allow_bucket_creation is False
        assert config.transfer_concurrency == 1  # a relay is not a fan-out


# ---------------------------------------------------------------------------
# Keys


class TestKeys:
    """Keys are identifiers, not paths — the adapter refuses anything else."""

    def test_the_production_key_shape_stores_and_reads_back(
        self, quarantine: S3QuarantineStore
    ) -> None:
        data = b"production-shaped key"
        _stored(quarantine, VALID_KEY, data)
        assert quarantine.stat(storage_key=VALID_KEY).sha256 == _sha(data)

    @pytest.mark.parametrize(
        "key",
        [
            "../escape",
            "software/../../escape",
            "software//double",
            "-leading-dash",
            "",
            "software/" + "x" * 1024,
            "software/key\x00null",
        ],
    )
    def test_anything_that_is_not_an_identifier_is_refused(
        self, quarantine: S3QuarantineStore, key: str
    ) -> None:
        with pytest.raises(StorageError, match="key"):
            quarantine.save_stream(
                storage_key=key, source=io.BytesIO(b"x"), max_size_bytes=16
            )


# ---------------------------------------------------------------------------
# Save / stat / exists / delete


class TestSave:
    def test_save_records_the_checksum_and_size(
        self, quarantine: S3QuarantineStore, tmp_path: Path
    ) -> None:
        source = tmp_path / "package.bin"
        source.write_bytes(b"staged bytes")
        quarantine.save(
            storage_key=VALID_KEY, source_path=source, sha256=_sha(b"staged bytes")
        )
        stored = quarantine.stat(storage_key=VALID_KEY)
        assert stored.size_bytes == len(b"staged bytes")
        assert stored.sha256 == _sha(b"staged bytes")
        assert stored.etag  # the store mints one; stat reports it

    def test_save_refuses_a_checksum_that_is_not_a_checksum(
        self, quarantine: S3QuarantineStore, tmp_path: Path
    ) -> None:
        source = tmp_path / "package.bin"
        source.write_bytes(b"bytes")
        with pytest.raises(StorageError, match="checksum"):
            quarantine.save(
                storage_key=VALID_KEY, source_path=source, sha256="not-a-hash"
            )

    def test_a_missing_source_is_a_caller_bug_not_a_storage_failure(
        self, quarantine: S3QuarantineStore, tmp_path: Path
    ) -> None:
        # The adapter's own comment states the policy: an OSError from the
        # source file is a caller bug, not a storage fault, so it propagates
        # as-is rather than being translated into a StorageError.
        with pytest.raises(FileNotFoundError):
            quarantine.save(
                storage_key=VALID_KEY,
                source_path=tmp_path / "absent.bin",
                sha256=_sha(b"x"),
            )


class TestStatExistsDelete:
    def test_stat_of_a_missing_object_is_a_file_not_found(
        self, quarantine: S3QuarantineStore
    ) -> None:
        with pytest.raises(StorageFileNotFoundError):
            quarantine.stat(storage_key=VALID_KEY)

    def test_exists_tracks_the_object(self, quarantine: S3QuarantineStore) -> None:
        assert quarantine.exists(storage_key=VALID_KEY) is False
        _stored(quarantine, VALID_KEY, b"data")
        assert quarantine.exists(storage_key=VALID_KEY) is True

    def test_delete_removes_and_is_idempotent(
        self, quarantine: S3QuarantineStore
    ) -> None:
        _stored(quarantine, VALID_KEY, b"data")
        quarantine.delete(storage_key=VALID_KEY)
        assert quarantine.exists(storage_key=VALID_KEY) is False
        quarantine.delete(storage_key=VALID_KEY)  # no error the second time


# ---------------------------------------------------------------------------
# save_stream


class TestSaveStream:
    def test_the_stream_is_hashed_and_bounded(
        self, quarantine: S3QuarantineStore
    ) -> None:
        stored = _stored(quarantine, VALID_KEY, b"abcd")
        assert stored.sha256 == _sha(b"abcd")
        assert stored.size_bytes == 4
        assert stored.etag is not None

    def test_an_oversized_stream_is_refused_mid_read_and_leaves_nothing(
        self, quarantine: S3QuarantineStore
    ) -> None:
        with pytest.raises(StorageWriteError, match="size limit"):
            quarantine.save_stream(
                storage_key=VALID_KEY,
                source=io.BytesIO(b"x" * 4096),
                max_size_bytes=1024,
            )
        # The partial upload is the one nobody owns, so the adapter removes it.
        assert quarantine.exists(storage_key=VALID_KEY) is False

    def test_a_zero_bound_is_refused_before_any_io(
        self, quarantine: S3QuarantineStore
    ) -> None:
        with pytest.raises(StorageWriteError, match="positive"):
            quarantine.save_stream(
                storage_key=VALID_KEY, source=io.BytesIO(b""), max_size_bytes=0
            )


# ---------------------------------------------------------------------------
# open_stream / open — and the isolation between the areas


class TestOpenStream:
    def test_the_object_reads_back_in_chunks(self, quarantine: S3QuarantineStore) -> None:
        _stored(quarantine, VALID_KEY, b"streamed payload")
        with quarantine.open_stream(storage_key=VALID_KEY) as chunks:
            assert b"".join(chunks) == b"streamed payload"

    def test_an_etag_pin_that_matches_reads(self, quarantine: S3QuarantineStore) -> None:
        stored = _stored(quarantine, VALID_KEY, b"pinned")
        with quarantine.open_stream(
            storage_key=VALID_KEY, expected_etag=stored.etag
        ) as chunks:
            assert b"".join(chunks) == b"pinned"

    def test_an_etag_pin_that_no_longer_matches_fails_loud(
        self, quarantine: S3QuarantineStore
    ) -> None:
        """A pinned read is a refusal, not a silent fallback.

        The object changed between the scan and the read; serving it anyway
        would serve bytes nobody verified.
        """
        _stored(quarantine, VALID_KEY, b"changed")
        with pytest.raises(StorageError):
            with quarantine.open_stream(
                storage_key=VALID_KEY, expected_etag='"deadbeef"'
            ) as chunks:
                list(chunks)

    def test_a_missing_object_is_a_file_not_found(
        self, quarantine: S3QuarantineStore
    ) -> None:
        with pytest.raises(StorageFileNotFoundError):
            with quarantine.open_stream(storage_key=VALID_KEY):
                pass


class TestAreaIsolation:
    """Quarantine is not downloadable; published is not relay-readable.

    The download port reads the published area only, so an object that never
    passed a verified Safe report cannot be served even with a valid key; the
    quarantine port reads quarantine only, so the relay never touches
    published bytes.
    """

    def test_the_download_port_cannot_read_quarantine(
        self, storage: S3Storage, published: S3PublishedStore
    ) -> None:
        S3QuarantineStore(storage).save_stream(
            storage_key=VALID_KEY, source=io.BytesIO(b"unscanned"), max_size_bytes=64
        )
        with pytest.raises(StorageFileNotFoundError):
            published.open(storage_key=VALID_KEY)

    def test_the_download_port_reads_published(
        self, storage: S3Storage, published: S3PublishedStore
    ) -> None:
        S3QuarantineStore(storage).save_stream(
            storage_key=VALID_KEY, source=io.BytesIO(b"published bytes"), max_size_bytes=64
        )
        storage.promote(storage_key=VALID_KEY)
        handle = published.open(storage_key=VALID_KEY)
        assert handle.read() == b"published bytes"
        handle.close()

    def test_the_quarantine_port_cannot_read_published(
        self, storage: S3Storage, quarantine: S3QuarantineStore
    ) -> None:
        S3QuarantineStore(storage).save_stream(
            storage_key=VALID_KEY, source=io.BytesIO(b"x"), max_size_bytes=8
        )
        storage.promote(storage_key=VALID_KEY)
        assert quarantine.exists(storage_key=VALID_KEY) is False
        with pytest.raises(StorageFileNotFoundError):
            quarantine.stat(storage_key=VALID_KEY)

    def test_the_published_port_reports_quarantine_only_objects_as_absent(
        self, published: S3PublishedStore
    ) -> None:
        assert published.exists(storage_key=VALID_KEY) is False


# ---------------------------------------------------------------------------
# Promotion


class TestPromotion:
    def test_promote_copies_verifies_and_drops_the_original(
        self, storage: S3Storage, quarantine: S3QuarantineStore, promoter: S3ArtifactPromoter
    ) -> None:
        data = b"the scanned bytes"
        stored = _stored(quarantine, VALID_KEY, data)
        promoter.promote(
            storage_key=VALID_KEY,
            expected_sha256=stored.sha256,
            expected_etag=stored.etag,
        )
        assert storage.stat(storage_key=VALID_KEY, area="published").sha256 == _sha(data)
        assert quarantine.exists(storage_key=VALID_KEY) is False

    def test_promote_refuses_a_checksum_that_does_not_match_the_scan(
        self, storage: S3Storage, quarantine: S3QuarantineStore, promoter: S3ArtifactPromoter
    ) -> None:
        _stored(quarantine, VALID_KEY, b"the stored bytes")
        with pytest.raises(StorageWriteError, match="checksum"):
            promoter.promote(
                storage_key=VALID_KEY, expected_sha256=_sha(b"different bytes"), expected_etag=None
            )
        # Nothing moved; the quarantine object is untouched for retry.
        assert quarantine.exists(storage_key=VALID_KEY) is True
        assert storage.exists(storage_key=VALID_KEY, area="published") is False

    def test_promote_refuses_an_etag_that_does_not_match_the_scan(
        self, quarantine: S3QuarantineStore, promoter: S3ArtifactPromoter
    ) -> None:
        _stored(quarantine, VALID_KEY, b"bytes")
        with pytest.raises(StorageWriteError, match="ETag"):
            promoter.promote(
                storage_key=VALID_KEY,
                expected_sha256=_sha(b"bytes"),
                expected_etag='"stale-etag"',
            )
        assert quarantine.exists(storage_key=VALID_KEY) is True

    def test_promote_is_idempotent_after_a_crash_before_the_commit(
        self, storage: S3Storage, promoter: S3ArtifactPromoter
    ) -> None:
        """A crash after the copy but before the lifecycle commit.

        The published object is already there and verified against the scan;
        re-running the promotion must land on it without re-copying. The
        post-crash state is staged directly: published holds the object,
        quarantine does not.
        """
        data = b"crash-recovery bytes"
        storage._client.put_object(  # noqa: SLF001 -- simulating a prior crash
            Bucket=PUBLISHED_BUCKET, Key=VALID_KEY, Body=data,
            Metadata={"sha256": _sha(data)},
        )
        promoter.promote(
            storage_key=VALID_KEY, expected_sha256=_sha(data), expected_etag=None
        )
        # Landed idempotently: the published object is intact.
        assert storage.stat(storage_key=VALID_KEY, area="published").sha256 == _sha(data)

    def test_promote_refuses_when_the_published_copy_does_not_match(
        self, storage: S3Storage, promoter: S3ArtifactPromoter
    ) -> None:
        """The crash-recovery branch, with a copy that fails verification."""
        storage._client.put_object(  # noqa: SLF001 -- simulating a corrupt copy
            Bucket=PUBLISHED_BUCKET, Key=VALID_KEY, Body=b"corrupt copy"
        )
        with pytest.raises(StorageWriteError, match="does not match"):
            promoter.promote(
                storage_key=VALID_KEY, expected_sha256=_sha(b"the scan's bytes"), expected_etag=None
            )

    def test_the_adapter_level_promote_moves_the_object(
        self, storage: S3Storage, quarantine: S3QuarantineStore
    ) -> None:
        _stored(quarantine, VALID_KEY, b"adapter-level promote")
        storage.promote(storage_key=VALID_KEY)
        assert storage.exists(storage_key=VALID_KEY, area="published") is True
        assert quarantine.exists(storage_key=VALID_KEY) is False


# ---------------------------------------------------------------------------
# Presigning


class TestPresignDownload:
    def test_the_signed_url_addresses_the_published_bucket(
        self, storage: S3Storage
    ) -> None:
        url, ttl = storage.presign_download(storage_key=VALID_KEY, filename="app.bin")
        parsed = urlparse(url)
        assert PUBLISHED_BUCKET in parsed.path
        assert VALID_KEY in parsed.path
        query = parse_qs(parsed.query)
        assert "X-Amz-Signature" in query
        assert query["X-Amz-Expires"] == ["120"]
        assert ttl == 120

    def test_the_disposition_forces_a_download_with_a_safe_filename(
        self, storage: S3Storage
    ) -> None:
        url, _ = storage.presign_download(storage_key=VALID_KEY, filename='evil"\r\nX: 1.bin')
        query = parse_qs(urlparse(url).query)
        disposition = query["response-content-disposition"][0]
        assert disposition.startswith("attachment;")
        assert "\r" not in disposition and "\n" not in disposition
        assert "evil" in disposition  # the name survives, sanitised

    def test_presigning_never_signs_the_quarantine_bucket(
        self, storage: S3Storage
    ) -> None:
        url, _ = storage.presign_download(storage_key=VALID_KEY, filename="app.bin")
        assert QUARANTINE_BUCKET not in urlparse(url).path


# ---------------------------------------------------------------------------
# Buckets, readiness, and error translation


class TestBucketsAndReadiness:
    def test_bucket_creation_is_refused_when_disabled(self) -> None:
        with mock_aws():
            adapter = S3Storage(_config(allow_bucket_creation=False))
            with pytest.raises(StorageUnavailableError, match="disabled"):
                adapter.ensure_buckets()

    def test_ensure_buckets_is_idempotent(self, storage: S3Storage) -> None:
        storage.ensure_buckets()
        storage.ensure_buckets()
        storage.check_ready()

    def test_check_ready_passes_once_the_buckets_exist(self, storage: S3Storage) -> None:
        storage.check_ready()  # no raise

    def test_a_missing_bucket_reports_misconfigured(self) -> None:
        with mock_aws():
            adapter = S3Storage(_config(allow_bucket_creation=False))
            with pytest.raises(StorageUnavailableError, match="misconfigured"):
                adapter.check_ready()

    def test_object_level_reads_of_a_missing_bucket_say_misconfigured(
        self,
    ) -> None:
        """A missing bucket is a misconfiguration, not a missing artifact.

        The store answers HeadObject against a missing bucket with
        ``NoSuchBucket``, which the translation maps to misconfigured — the
        same answer the readiness probe gives. Only a missing *key* in a
        bucket that exists is "object not found" (pinned in
        ``TestStatExistsDelete``).
        """
        with mock_aws():
            adapter = S3Storage(_config(allow_bucket_creation=False))
            with pytest.raises(StorageUnavailableError, match="misconfigured"):
                adapter.stat(storage_key=VALID_KEY)

    def test_storage_errors_never_carry_the_endpoint_or_credentials(
        self,
    ) -> None:
        with mock_aws():
            adapter = S3Storage(_config(allow_bucket_creation=False))
            try:
                adapter.stat(storage_key=VALID_KEY)
            except StorageError as exc:
                message = str(exc)
                assert ENDPOINT not in message
                assert ACCESS_KEY not in message
                assert SECRET_KEY not in message
                assert QUARANTINE_BUCKET not in message
            else:  # pragma: no cover
                pytest.fail("expected the missing-bucket failure")


# ---------------------------------------------------------------------------
# The lying server: guards that an honest mock cannot provoke


class _LyingClient:
    """An S3 client that reports what did not happen.

    The guards this section exists for — a stored size that disagrees with the
    file sent, a copy that disagrees with its source, a network that dies
    mid-request — are unreachable against a server that tells the truth. The
    fake answers per (bucket, key) from a dict the test fills, raises whatever
    the test tells it to raise, and records every call. It is injected over
    the adapter's boto client; nothing else about the adapter is stubbed.
    """

    def __init__(self) -> None:
        self.heads: dict[tuple[str, str], dict] = {}
        self.head_errors: dict[tuple[str, str], Exception] = {}
        self.calls: list[tuple[str, tuple]] = []
        self.upload_error: Exception | None = None
        self.upload_extras: list[dict] = []

    # -- writes ----------------------------------------------------------
    def upload_file(self, filename, bucket, key, ExtraArgs=None, Config=None):
        self.calls.append(("upload_file", (bucket, key)))
        if ExtraArgs:
            self.upload_extras.append(dict(ExtraArgs))
        if self.upload_error is not None:
            raise self.upload_error

    def upload_fileobj(self, fileobj, bucket, key, ExtraArgs=None, Config=None):
        self.calls.append(("upload_fileobj", (bucket, key)))
        if ExtraArgs:
            self.upload_extras.append(dict(ExtraArgs))
        while fileobj.read(1024 * 1024):
            pass  # drain, the way a real transfer would

    def delete_object(self, Bucket, Key):
        self.calls.append(("delete_object", (Bucket, Key)))

    def copy(self, copy_source, bucket, key, ExtraArgs=None, Config=None):
        self.calls.append(("copy", (bucket, key)))

    def copy_object(self, Bucket, Key, CopySource=None, ExtraArgs=None, **kwargs):
        self.calls.append(("copy_object", (Bucket, Key)))

    # -- reads -----------------------------------------------------------
    def head_object(self, Bucket, Key):
        key = (Bucket, Key)
        if key in self.head_errors:
            raise self.head_errors[key]
        if key not in self.heads:
            raise StorageFileNotFoundError("Object not found.")
        return self.heads[key]


def _lying_storage(lying: _LyingClient) -> S3Storage:
    """An adapter over the lying client (no moto: the fake answers everything)."""
    adapter = S3Storage(_config())
    adapter._client = lying  # noqa: SLF001 -- the injection point under test
    return adapter


class TestLyingServer:
    def test_a_stored_size_that_disagrees_is_a_write_error_and_a_cleanup(
        self, tmp_path: Path
    ) -> None:
        lying = _LyingClient()
        lying.heads[(QUARANTINE_BUCKET, VALID_KEY)] = {
            "ContentLength": 999,  # the file sent is 11 bytes
            "ETag": '"x"',
            "Metadata": {"sha256": _sha(b"hello world")},
        }
        source = tmp_path / "package.bin"
        source.write_bytes(b"hello world")
        with pytest.raises(StorageWriteError, match="does not match"):
            _lying_storage(lying).save(
                storage_key=VALID_KEY, source_path=source, sha256=_sha(b"hello world")
            )
        assert ("delete_object", (QUARANTINE_BUCKET, VALID_KEY)) in lying.calls

    def test_a_stream_whose_stored_size_disagrees_is_a_write_error(
        self,
    ) -> None:
        lying = _LyingClient()
        lying.heads[(QUARANTINE_BUCKET, VALID_KEY)] = {
            "ContentLength": 999,
            "ETag": '"x"',
            "Metadata": {},
        }
        with pytest.raises(StorageWriteError, match="does not match"):
            _lying_storage(lying).save_stream(
                storage_key=VALID_KEY, source=io.BytesIO(b"abcd"), max_size_bytes=64
            )
        assert ("delete_object", (QUARANTINE_BUCKET, VALID_KEY)) in lying.calls

    def test_a_network_failure_mid_request_is_unavailable_not_a_write_error(
        self, tmp_path: Path
    ) -> None:
        lying = _LyingClient()
        lying.upload_error = EndpointConnectionError(endpoint_url=ENDPOINT)
        source = tmp_path / "package.bin"
        source.write_bytes(b"bytes")
        with pytest.raises(StorageUnavailableError, match="unreachable"):
            _lying_storage(lying).save(
                storage_key=VALID_KEY, source_path=source, sha256=_sha(b"bytes")
            )

    def test_a_copy_that_disagrees_with_its_source_is_refused_and_removed(
        self,
    ) -> None:
        lying = _LyingClient()
        lying.heads[(QUARANTINE_BUCKET, VALID_KEY)] = {
            "ContentLength": 11,
            "ETag": '"e1"',
            "Metadata": {"sha256": _sha(b"hello world")},
        }
        # The published copy comes back with a different size: the post-copy
        # verification must catch it and remove the bad copy.
        lying.heads[(PUBLISHED_BUCKET, VALID_KEY)] = {
            "ContentLength": 12,
            "ETag": '"e2"',
            "Metadata": {"sha256": _sha(b"hello world")},
        }
        adapter = _lying_storage(lying)
        with pytest.raises(StorageWriteError, match="integrity verification"):
            S3ArtifactPromoter(adapter).promote(
                storage_key=VALID_KEY,
                # stat() strips the surrounding quotes off the ETag, so the
                # pin is compared against the bare value.
                expected_sha256=_sha(b"hello world"),
                expected_etag="e1",
            )
        assert ("delete_object", (PUBLISHED_BUCKET, VALID_KEY)) in lying.calls

    def test_upload_forces_octet_stream_and_honours_server_side_encryption(
        self, tmp_path: Path
    ) -> None:
        lying = _LyingClient()
        lying.heads[(QUARANTINE_BUCKET, VALID_KEY)] = {
            "ContentLength": 5,
            "ETag": '"x"',
            "Metadata": {"sha256": _sha(b"hello")},
        }
        adapter = S3Storage(_config(server_side_encryption="AES256"))
        adapter._client = lying  # noqa: SLF001 -- the injection point under test
        source = tmp_path / "package.bin"
        source.write_bytes(b"hello")
        adapter.save(storage_key=VALID_KEY, source_path=source, sha256=_sha(b"hello"))
        extras = lying.upload_extras[-1]
        # The client's declared content type is never trusted, and the
        # configured encryption rides along on every upload.
        assert extras["ContentType"] == "application/octet-stream"
        assert extras["ServerSideEncryption"] == "AES256"


# ---------------------------------------------------------------------------
# Multipart


class TestMultipart:
    def test_a_large_object_travels_multipart_and_reads_back_in_chunks(
        self, quarantine: S3QuarantineStore
    ) -> None:
        # A low multipart threshold exercises the transfer config without
        # uploading the 64 MiB production default's worth of data.
        with mock_aws():
            adapter = S3Storage(
                _config(
                    multipart_threshold=5 * 1024 * 1024,
                    multipart_chunk=5 * 1024 * 1024,
                )
            )
            adapter.ensure_buckets()
            store = S3QuarantineStore(adapter)
            data = bytes(range(256)) * (11 * 1024 * 1024 // 256)
            stored = store.save_stream(
                storage_key=VALID_KEY, source=io.BytesIO(data), max_size_bytes=len(data)
            )
            assert stored.size_bytes == len(data)
            assert stored.sha256 == _sha(data)
            # open_stream chunks at 4 MiB: an 11 MiB object is three chunks.
            with store.open_stream(storage_key=VALID_KEY) as chunks:
                pieces = list(chunks)
            assert b"".join(pieces) == data
            assert len(pieces) == 3
            assert [len(p) for p in pieces] == [4 * 1024 * 1024, 4 * 1024 * 1024, 3 * 1024 * 1024]


# ---------------------------------------------------------------------------
# The port views delegate, and only to their area


class TestPortViews:
    def test_the_quarantine_view_returns_the_stored_metadata(
        self, quarantine: S3QuarantineStore
    ) -> None:
        stored = _stored(quarantine, VALID_KEY, b"view metadata")
        again = quarantine.stat(storage_key=VALID_KEY)
        assert again.size_bytes == stored.size_bytes
        assert again.sha256 == stored.sha256

    def test_the_published_view_presigns_as_a_signed_download_url(
        self, published: S3PublishedStore
    ) -> None:
        signed = published.presign_download(storage_key=VALID_KEY, filename="app.bin")
        assert signed.url.startswith(("http://", "https://"))
        assert signed.token == ""  # a presigned URL carries its own signature
        assert signed.expires_at > 0

    def test_the_published_view_deletes_from_the_published_area(
        self, storage: S3Storage, published: S3PublishedStore, quarantine: S3QuarantineStore
    ) -> None:
        _stored(quarantine, VALID_KEY, b"x")
        storage.promote(storage_key=VALID_KEY)
        published.delete(storage_key=VALID_KEY)
        assert storage.exists(storage_key=VALID_KEY, area="published") is False
