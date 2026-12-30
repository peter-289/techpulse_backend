"""S3 adapter: ``app/infrastructure/storage/s3_storage.py``.

Works against RustFS and any other S3-compatible store. The adapter is synchronous
to match the current port; callers run it with ``asyncio.to_thread`` (the service
already does). boto3 clients are thread-safe, and ``upload_file`` / ``copy`` do
managed multipart transfers, so large binaries are streamed from disk and never
held in memory.

Requires ``boto3`` and ``botocore`` >= 1.36 (for the checksum settings below).
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote, urlparse

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ReadTimeoutError,
)

from app.modules.software_management.domain.ports.download_signer import (
    SignedDownloadUrl,
)
from app.modules.software_management.domain.ports.storage import (
    ArtifactPromoter,
    PublishedStore,
    QuarantineStore,
    StorageError,
    StorageFileNotFoundError,
    StorageUnavailableError,
    StorageWriteError,
    StoredObject,
)

logger = logging.getLogger(__name__)


class StorageArea(StrEnum):
    """Which bucket an operation addresses.

    Adapter-internal: the split ports (``QuarantineStore`` / ``PublishedStore``)
    already encode the area in their type, so callers of those ports never name
    an area. It survives here because one ``S3Storage`` instance serves both
    buckets and its lower-level operations take the area explicitly.
    """

    QUARANTINE = "quarantine"
    PUBLISHED = "published"


MIB = 1024 * 1024
_MIN_PART_SIZE = 5 * MIB  # S3 minimum for every part except the last
_MAX_PRESIGN_SECONDS = 900
_OCTET_STREAM = "application/octet-stream"

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.\-]{0,1023}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_NOT_FOUND_CODES = {"404", "NoSuchKey", "NotFound"}
_CONFIG_CODES = {
    "AccessDenied",
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "NoSuchBucket",
    "RequestTimeTooSkewed",
    "InvalidBucketName",
}
_UNAVAILABLE_CODES = {
    "SlowDown",
    "ServiceUnavailable",
    "InternalError",
    "RequestTimeout",
}
_NETWORK_ERRORS = (
    EndpointConnectionError,
    ConnectTimeoutError,
    ReadTimeoutError,
    ConnectionClosedError,
)


@dataclass(frozen=True, slots=True)
class S3StorageConfig:
    endpoint_url: str
    access_key_id: str
    secret_access_key: str
    bucket_quarantine: str
    bucket_published: str
    # Browser-reachable endpoint used ONLY to sign download URLs. Inside Docker the
    # app reaches RustFS at http://rustfs:9000 but a browser cannot, and SigV4 signs
    # the host, so the URL must be signed for the host the browser will call.
    public_endpoint_url: str | None = None
    region: str = "us-east-1"
    # RustFS accepts virtual-hosted style only when RUSTFS_SERVER_DOMAINS and
    # wildcard DNS are configured. Path style works everywhere.
    addressing_style: str = "path"
    verify_tls: bool | str = True  # True, False (dev only), or a CA bundle path
    server_side_encryption: str | None = None  # "AES256" or "aws:kms"; verify support
    connect_timeout: float = 5.0
    read_timeout: float = 60.0
    max_attempts: int = 4
    max_pool_connections: int = 20
    multipart_threshold: int = 64 * MIB
    multipart_chunk: int = 16 * MIB
    transfer_concurrency: int = 4
    presign_ttl_seconds: int = 120
    require_tls: bool = False  # set True in production
    allow_bucket_creation: bool = False  # set True in development only

    def __post_init__(self) -> None:
        for url in (self.endpoint_url, self.public_endpoint_url):
            if url is None:
                continue
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise StorageUnavailableError(
                    "Storage endpoint must be an http(s) URL."
                )
            if self.require_tls and parsed.scheme != "https":
                raise StorageUnavailableError("Storage endpoints must use https.")
        if self.require_tls and self.verify_tls is False:
            raise StorageUnavailableError("TLS verification cannot be disabled.")
        if self.bucket_quarantine == self.bucket_published:
            raise StorageUnavailableError(
                "Quarantine and published buckets must differ."
            )
        if self.addressing_style not in {"path", "virtual", "auto"}:
            raise StorageUnavailableError("Invalid addressing style.")
        if self.multipart_chunk < _MIN_PART_SIZE:
            raise StorageWriteError("Multipart chunk must be at least 5 MiB.")
        if not 1 <= self.presign_ttl_seconds <= _MAX_PRESIGN_SECONDS:
            raise StorageUnavailableError(
                "Presign TTL must be between 1 and 900 seconds."
            )
        if self.require_tls and self.allow_bucket_creation:
            raise StorageUnavailableError(
                "Bucket auto-creation is for development only."
            )

    @classmethod
    def from_settings(cls, settings) -> S3StorageConfig:
        return cls(
            endpoint_url=settings.S3_ENDPOINT_URL,
            public_endpoint_url=settings.S3_PUBLIC_ENDPOINT_URL or None,
            access_key_id=settings.S3_ACCESS_KEY_ID,
            secret_access_key=settings.S3_SECRET_ACCESS_KEY,
            bucket_quarantine=settings.S3_BUCKET_QUARANTINE,
            bucket_published=settings.S3_BUCKET_PUBLISHED,
            region=settings.S3_REGION,
            addressing_style=settings.S3_ADDRESSING_STYLE,
            verify_tls=settings.S3_VERIFY_TLS,
            server_side_encryption=settings.S3_SERVER_SIDE_ENCRYPTION,
            connect_timeout=settings.S3_CONNECT_TIMEOUT,
            read_timeout=settings.S3_READ_TIMEOUT,
            max_attempts=settings.S3_MAX_ATTEMPTS,
            max_pool_connections=settings.S3_MAX_POOL_CONNECTIONS,
            multipart_threshold=settings.S3_MULTIPART_THRESHOLD_MB * MIB,
            multipart_chunk=settings.S3_MULTIPART_CHUNK_MB * MIB,
            transfer_concurrency=settings.S3_TRANSFER_CONCURRENCY,
            presign_ttl_seconds=settings.S3_PRESIGN_TTL_SECONDS,
            require_tls=settings.is_production,
            allow_bucket_creation=settings.S3_AUTO_CREATE_BUCKETS,
        )

    @classmethod
    def from_worker_settings(cls, settings) -> S3StorageConfig:
        """Build the transfer-worker identity, never the API identity."""
        return cls(
            endpoint_url=settings.S3_ENDPOINT_URL,
            public_endpoint_url=None,
            access_key_id=settings.S3_WORKER_ACCESS_KEY_ID,
            secret_access_key=settings.S3_WORKER_SECRET_ACCESS_KEY,
            bucket_quarantine=settings.S3_BUCKET_QUARANTINE,
            bucket_published=settings.S3_BUCKET_PUBLISHED,
            region=settings.S3_REGION,
            addressing_style=settings.S3_ADDRESSING_STYLE,
            verify_tls=settings.S3_VERIFY_TLS,
            server_side_encryption=settings.S3_SERVER_SIDE_ENCRYPTION,
            connect_timeout=settings.S3_CONNECT_TIMEOUT,
            read_timeout=settings.S3_READ_TIMEOUT,
            max_attempts=settings.S3_MAX_ATTEMPTS,
            max_pool_connections=settings.S3_MAX_POOL_CONNECTIONS,
            multipart_threshold=settings.S3_MULTIPART_THRESHOLD_MB * MIB,
            multipart_chunk=settings.S3_MULTIPART_CHUNK_MB * MIB,
            transfer_concurrency=1,
            presign_ttl_seconds=settings.S3_PRESIGN_TTL_SECONDS,
            require_tls=settings.is_production,
            allow_bucket_creation=False,
        )


def _validate_key(storage_key: str) -> str:
    """Keys are generated by us from UUIDs; reject anything else (defence in depth)."""
    if not _KEY_RE.fullmatch(storage_key or ""):
        raise StorageError("Invalid storage key.")
    if ".." in storage_key.split("/") or "//" in storage_key:
        raise StorageError("Invalid storage key.")
    return storage_key


def _content_disposition(filename: str) -> str:
    """Force a download and neutralize the filename (RFC 6266 / 5987)."""
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]", "_", filename)[:150].strip() or "download"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"


def _quoted_etag(etag: str) -> str:
    """The wire form of an entity tag: quoted, per RFC 7232.

    ``stat`` and ``save_stream`` hand back the bare value — it is an identity
    in the port's vocabulary — but ``If-Match`` and ``CopySourceIfMatch``
    headers carry the quoted form. A server that compares literally refuses
    the bare one with a 412, which fails a promotion that should succeed.
    """
    return '"' + etag.strip('"') + '"'


#: Operations that address buckets rather than objects. A not-found from one
#: of these means the bucket is missing — a misconfiguration, not a missing
#: artifact — and the readiness probe must be able to say so.
_BUCKET_OPERATIONS = frozenset({"ready", "ensure_buckets"})


def _translate(exc: Exception, operation: str) -> StorageError:
    """Map boto errors to port errors. Messages never include endpoints or keys."""
    if isinstance(exc, StorageError):
        return exc
    if isinstance(exc, _NETWORK_ERRORS):
        logger.warning("storage %s: network error (%s)", operation, type(exc).__name__)
        return StorageUnavailableError("Storage is unreachable.")
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        code = str(error.get("Code", ""))
        http_status = int(
            exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        )
        logger.warning(
            "storage %s failed: code=%s status=%s", operation, code, http_status
        )
        if code in _NOT_FOUND_CODES:
            if operation in _BUCKET_OPERATIONS:
                return StorageUnavailableError("Storage is misconfigured.")
            return StorageFileNotFoundError("Object not found.")
        if code in _CONFIG_CODES:
            return StorageUnavailableError("Storage is misconfigured.")
        if code in _UNAVAILABLE_CODES or http_status >= 500:
            return StorageUnavailableError("Storage is temporarily unavailable.")
        return StorageError("Storage operation failed.")
    if isinstance(exc, BotoCoreError):
        logger.warning("storage %s failed: %s", operation, type(exc).__name__)
        return StorageError("Storage operation failed.")
    return StorageError("Storage operation failed.")


class S3Storage:
    """``Storage`` implementation over any S3-compatible endpoint."""

    def __init__(self, config: S3StorageConfig) -> None:
        self._cfg = config
        self._buckets = {
            StorageArea.QUARANTINE: config.bucket_quarantine,
            StorageArea.PUBLISHED: config.bucket_published,
        }
        self._client = self._make_client(config.endpoint_url)
        # Signing is a local computation: no request is sent with this client.
        self._signing_client = self._make_client(
            config.public_endpoint_url or config.endpoint_url
        )
        self._transfer = TransferConfig(
            multipart_threshold=config.multipart_threshold,
            multipart_chunksize=config.multipart_chunk,
            max_concurrency=config.transfer_concurrency,
            use_threads=True,
        )

    def _make_client(self, endpoint_url: str):
        cfg = self._cfg
        return boto3.session.Session().client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=cfg.region,
            aws_access_key_id=cfg.access_key_id,
            aws_secret_access_key=cfg.secret_access_key,
            verify=cfg.verify_tls,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": cfg.addressing_style},
                retries={"max_attempts": cfg.max_attempts, "mode": "standard"},
                connect_timeout=cfg.connect_timeout,
                read_timeout=cfg.read_timeout,
                max_pool_connections=cfg.max_pool_connections,
                # boto3 >= 1.36 adds CRC checksums to every request by default, which
                # S3-compatible stores may reject. Only send them when required.
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def _bucket(self, area: StorageArea) -> str:
        return self._buckets[area]

    # ------------------------------------------------------------------ port --

    def save(
        self,
        *,
        storage_key: str,
        source_path: Path | str,
        area: StorageArea = StorageArea.QUARANTINE,
        sha256: str | None = None,
    ) -> None:
        key = _validate_key(storage_key)
        path = Path(source_path)
        size = path.stat().st_size  # OSError here is a caller bug, not a storage fault
        bucket = self._bucket(area)

        extra: dict = {"ContentType": _OCTET_STREAM}  # never trust a client type
        if sha256 is not None:
            if not _SHA256_RE.fullmatch(sha256.lower()):
                raise StorageError("Invalid checksum.")
            extra["Metadata"] = {"sha256": sha256.lower()}
        if self._cfg.server_side_encryption:
            extra["ServerSideEncryption"] = self._cfg.server_side_encryption

        try:
            self._client.upload_file(
                str(path), bucket, key, ExtraArgs=extra, Config=self._transfer
            )
            head = self._client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise _translate(exc, "save") from exc

        if int(head["ContentLength"]) != size:
            self._best_effort_delete(bucket, key)
            raise StorageWriteError("Stored size does not match the uploaded file.")

    def save_stream(
        self,
        *,
        storage_key: str,
        source: BinaryIO,
        max_size_bytes: int,
    ) -> StoredObject:
        """Upload an opaque request stream directly to quarantine."""
        key = _validate_key(storage_key)
        if max_size_bytes <= 0:
            raise StorageWriteError("Maximum stream size must be positive.")
        digest = hashlib.sha256()
        total = 0

        class HashingReader:
            def read(self, size: int = -1) -> bytes:
                nonlocal total
                # Requested sizes are honoured faithfully. The transfer
                # manager decides single-PUT versus multipart by comparing a
                # probe read against the threshold, and a capped read reports
                # every stream as smaller than it is — which silently
                # truncates uploads above the cap. A read with no size is a
                # read-to-end and must return the remainder, not a slice.
                if size is None or size < 0:
                    chunk = source.read()
                else:
                    chunk = source.read(size)
                if not chunk:
                    return b""
                total += len(chunk)
                if total > max_size_bytes:
                    raise StorageWriteError("Uploaded artifact exceeds the size limit.")
                digest.update(chunk)
                return chunk

        bucket = self._bucket(StorageArea.QUARANTINE)
        try:
            self._client.upload_fileobj(
                HashingReader(),
                bucket,
                key,
                ExtraArgs={"ContentType": _OCTET_STREAM},
                Config=self._transfer,
            )
            # The checksum is only known once the stream has been consumed,
            # and promotion verifies the quarantined object against it by
            # reading it back from metadata — so stamp it on with a
            # metadata-replace copy, then head once for the final size and
            # the ETag the copy minted.
            self._client.copy_object(
                Bucket=bucket,
                Key=key,
                CopySource={"Bucket": bucket, "Key": key},
                Metadata={"sha256": digest.hexdigest()},
                MetadataDirective="REPLACE",
            )
            head = self._client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            self._best_effort_delete(bucket, key)
            if isinstance(exc, StorageWriteError):
                raise
            raise _translate(exc, "save_stream") from exc
        if int(head["ContentLength"]) != total:
            self._best_effort_delete(self._bucket(StorageArea.QUARANTINE), key)
            raise StorageWriteError("Stored stream size does not match the upload.")
        return StoredObject(
            storage_key=key,
            size_bytes=total,
            etag=(head.get("ETag") or "").strip('"') or None,
            sha256=digest.hexdigest(),
        )

    def delete(
        self, *, storage_key: str, area: StorageArea = StorageArea.QUARANTINE
    ) -> None:
        key = _validate_key(storage_key)
        try:
            self._client.delete_object(Bucket=self._bucket(area), Key=key)  # idempotent
        except Exception as exc:
            raise _translate(exc, "delete") from exc

    def exists(
        self, *, storage_key: str, area: StorageArea = StorageArea.QUARANTINE
    ) -> bool:
        try:
            self.stat(storage_key=storage_key, area=area)
        except StorageFileNotFoundError:
            return False
        return True

    def stat(
        self, *, storage_key: str, area: StorageArea = StorageArea.QUARANTINE
    ) -> StoredObject:
        key = _validate_key(storage_key)
        try:
            head = self._client.head_object(Bucket=self._bucket(area), Key=key)
        except Exception as exc:
            raise _translate(exc, "stat") from exc
        metadata = {k.lower(): v for k, v in (head.get("Metadata") or {}).items()}
        return StoredObject(
            storage_key=key,
            size_bytes=int(head["ContentLength"]),
            etag=(head.get("ETag") or "").strip('"') or None,
            sha256=metadata.get("sha256"),
        )

    @contextmanager
    def open_stream(
        self, *, storage_key: str, expected_etag: str | None = None
    ) -> Iterator[Iterator[bytes]]:
        """Yield a bounded S3 body stream, pinned to the expected ETag.

        This deliberately exposes only an iterator of opaque chunks. It does not
        spool, seek, parse, or log object bytes.
        """
        key = _validate_key(storage_key)
        params: dict[str, str] = {
            "Bucket": self._bucket(StorageArea.QUARANTINE),
            "Key": key,
        }
        if expected_etag:
            params["IfMatch"] = _quoted_etag(expected_etag)
        body = None
        try:
            response = self._client.get_object(**params)
            body = response["Body"]

            def chunks() -> Iterator[bytes]:
                yield from body.iter_chunks(chunk_size=4 * MIB)

            yield chunks()
        except Exception as exc:
            raise _translate(exc, "open_stream") from exc
        finally:
            if body is not None:
                body.close()

    def open(self, *, storage_key: str):
        """Open a published object for download streaming.

        Quarantine is intentionally not readable through the generic download
        port; relay workers use ``open_stream`` instead.
        """
        key = _validate_key(storage_key)
        body = None
        try:
            body = self._client.get_object(
                Bucket=self._bucket(StorageArea.PUBLISHED), Key=key
            )["Body"]
            return body
        except Exception as exc:
            if body is not None:
                body.close()
            raise _translate(exc, "open_published") from exc

    def promote(self, *, storage_key: str) -> None:
        key = _validate_key(storage_key)
        source = (
            self.stat(storage_key=key, area=StorageArea.QUARANTINE)
            if not self.exists(storage_key=key, area=StorageArea.PUBLISHED)
            else None
        )

        if source is not None:
            try:
                self._client.copy(
                    {"Bucket": self._bucket(StorageArea.QUARANTINE), "Key": key},
                    self._bucket(StorageArea.PUBLISHED),
                    key,
                    Config=self._transfer,
                )
            except Exception as exc:
                raise _translate(exc, "promote") from exc

            copied = self.stat(storage_key=key, area=StorageArea.PUBLISHED)
            if copied.size_bytes != source.size_bytes or copied.sha256 != source.sha256:
                self._best_effort_delete(self._bucket(StorageArea.PUBLISHED), key)
                raise StorageWriteError("Promoted object does not match the original.")

        # Only now is it safe to drop the quarantine copy. Re-running promote after
        # a crash lands here with the published copy already in place.
        self.delete(storage_key=key, area=StorageArea.QUARANTINE)

    def presign_download(self, *, storage_key: str, filename: str) -> tuple[str, int]:
        key = _validate_key(storage_key)
        ttl = self._cfg.presign_ttl_seconds
        try:
            url = self._signing_client.generate_presigned_url(
                "get_object",
                Params={
                    "Bucket": self._bucket(StorageArea.PUBLISHED),  # never quarantine
                    "Key": key,
                    "ResponseContentDisposition": _content_disposition(filename),
                    "ResponseContentType": _OCTET_STREAM,
                },
                ExpiresIn=ttl,
                HttpMethod="GET",
            )
        except Exception as exc:
            raise _translate(exc, "presign") from exc
        return url, ttl

    # ------------------------------------------------------------ operations --

    def check_ready(self) -> None:
        """Readiness probe: both buckets reachable with the configured credentials."""
        for area in StorageArea:
            try:
                self._client.head_bucket(Bucket=self._bucket(area))
            except Exception as exc:
                raise _translate(exc, "ready") from exc

    def ensure_buckets(self) -> None:
        """Create missing buckets. Development only; production buckets come from IaC."""
        if not self._cfg.allow_bucket_creation:
            raise StorageUnavailableError("Bucket creation is disabled.")
        for area in StorageArea:
            bucket = self._bucket(area)
            try:
                self._client.head_bucket(Bucket=bucket)
                continue
            except ClientError as exc:
                if (
                    str(exc.response.get("Error", {}).get("Code"))
                    not in _NOT_FOUND_CODES
                ):
                    raise _translate(exc, "ensure_buckets") from exc
            except Exception as exc:
                raise _translate(exc, "ensure_buckets") from exc
            try:
                params: dict = {"Bucket": bucket}
                if self._cfg.region != "us-east-1":
                    params["CreateBucketConfiguration"] = {
                        "LocationConstraint": self._cfg.region
                    }
                self._client.create_bucket(**params)
            except Exception as exc:
                raise _translate(exc, "ensure_buckets") from exc

    def _best_effort_delete(self, bucket: str, key: str) -> None:
        try:
            self._client.delete_object(Bucket=bucket, Key=key)
        except Exception:
            logger.exception("storage cleanup failed for an object in %s", bucket)


class S3QuarantineStore(QuarantineStore):
    """Quarantine-only view of the S3 adapter."""

    def __init__(self, storage: S3Storage) -> None:
        self._storage = storage

    def save(self, *, storage_key: str, source_path: Path, sha256: str) -> StoredObject:
        self._storage.save(
            storage_key=storage_key,
            source_path=source_path,
            area=StorageArea.QUARANTINE,
            sha256=sha256,
        )
        return self.stat(storage_key=storage_key)

    def save_stream(
        self,
        *,
        storage_key: str,
        source: BinaryIO,
        max_size_bytes: int,
    ) -> StoredObject:
        # The underlying adapter already writes streams to quarantine only.
        return self._storage.save_stream(
            storage_key=storage_key,
            source=source,
            max_size_bytes=max_size_bytes,
        )

    def stat(self, *, storage_key: str) -> StoredObject:
        return self._storage.stat(storage_key=storage_key, area=StorageArea.QUARANTINE)

    def open_stream(self, *, storage_key: str, expected_etag: str | None = None):
        # ETag-pinned reads are a quarantine-relay concern; the adapter owns
        # the conditional GET.
        return self._storage.open_stream(
            storage_key=storage_key, expected_etag=expected_etag
        )

    def exists(self, *, storage_key: str) -> bool:
        return self._storage.exists(
            storage_key=storage_key, area=StorageArea.QUARANTINE
        )

    def delete(self, *, storage_key: str) -> None:
        self._storage.delete(storage_key=storage_key, area=StorageArea.QUARANTINE)


class S3PublishedStore(PublishedStore):
    """Published-only view of the S3 adapter."""

    def __init__(self, storage: S3Storage) -> None:
        self._storage = storage

    def exists(self, *, storage_key: str) -> bool:
        return self._storage.exists(storage_key=storage_key, area=StorageArea.PUBLISHED)

    def delete(self, *, storage_key: str) -> None:
        self._storage.delete(storage_key=storage_key, area=StorageArea.PUBLISHED)

    def open(self, *, storage_key: str) -> BinaryIO:
        # The underlying adapter reads this area only; quarantine is not
        # reachable from a PublishedStore handle.
        return self._storage.open(storage_key=storage_key)

    def presign_download(self, *, storage_key: str, filename: str) -> SignedDownloadUrl:
        url, ttl = self._storage.presign_download(
            storage_key=storage_key, filename=filename
        )
        return SignedDownloadUrl(
            url=url,
            expires_at=int((datetime.now(UTC) + timedelta(seconds=ttl)).timestamp()),
            token="",
        )


class S3ArtifactPromoter(ArtifactPromoter):
    """Promotes quarantine objects only after an ETag and hash check."""

    def __init__(self, storage: S3Storage) -> None:
        self._storage = storage

    def promote(
        self,
        *,
        storage_key: str,
        expected_sha256: str,
        expected_etag: str | None,
    ) -> None:
        try:
            source = self._storage.stat(
                storage_key=storage_key, area=StorageArea.QUARANTINE
            )
        except StorageFileNotFoundError:
            # A crash can occur after the copy/delete and before the database
            # commit. Treat an already verified published object as idempotent.
            published = self._storage.stat(
                storage_key=storage_key, area=StorageArea.PUBLISHED
            )
            if published.sha256 != expected_sha256:
                raise StorageWriteError("Published object does not match the scan.")
            return
        if source.sha256 != expected_sha256:
            raise StorageWriteError("Quarantine checksum does not match the scan.")
        if expected_etag is not None and source.etag != expected_etag:
            raise StorageWriteError("Quarantine ETag does not match the scan.")

        if not self._storage.exists(
            storage_key=storage_key, area=StorageArea.PUBLISHED
        ):
            try:
                self._storage._client.copy(
                    {
                        "Bucket": self._storage._bucket(StorageArea.QUARANTINE),
                        "Key": storage_key,
                    },
                    self._storage._bucket(StorageArea.PUBLISHED),
                    storage_key,
                    ExtraArgs=(
                        {"CopySourceIfMatch": _quoted_etag(expected_etag)}
                        if expected_etag is not None
                        else None
                    ),
                    Config=self._storage._transfer,
                )
            except Exception as exc:
                raise _translate(exc, "promote") from exc

        copied = self._storage.stat(storage_key=storage_key, area=StorageArea.PUBLISHED)
        if copied.size_bytes != source.size_bytes or copied.sha256 != expected_sha256:
            self._storage._best_effort_delete(
                self._storage._bucket(StorageArea.PUBLISHED), storage_key
            )
            raise StorageWriteError("Promoted object failed integrity verification.")

        self._storage.delete(storage_key=storage_key, area=StorageArea.QUARANTINE)
