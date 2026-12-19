"""S3 adapter: ``app/infrastructure/storage/s3_storage.py``.

Works against RustFS and any other S3-compatible store. The adapter is synchronous
to match the current port; callers run it with ``asyncio.to_thread`` (the service
already does). boto3 clients are thread-safe, and ``upload_file`` / ``copy`` do
managed multipart transfers, so large binaries are streamed from disk and never
held in memory.

Requires ``boto3`` and ``botocore`` >= 1.36 (for the checksum settings below).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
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

from app.modules.software_management.domain.ports.storage import (
    StorageArea,
    StorageConfigurationError,
    StorageError,
    StorageIntegrityError,
    StorageObjectNotFoundError,
    StorageUnavailableError,
    StoredObject,
)

logger = logging.getLogger(__name__)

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
                raise StorageConfigurationError(
                    "Storage endpoint must be an http(s) URL."
                )
            if self.require_tls and parsed.scheme != "https":
                raise StorageConfigurationError("Storage endpoints must use https.")
        if self.require_tls and self.verify_tls is False:
            raise StorageConfigurationError("TLS verification cannot be disabled.")
        if self.bucket_quarantine == self.bucket_published:
            raise StorageConfigurationError(
                "Quarantine and published buckets must differ."
            )
        if self.addressing_style not in {"path", "virtual", "auto"}:
            raise StorageConfigurationError("Invalid addressing style.")
        if self.multipart_chunk < _MIN_PART_SIZE:
            raise StorageConfigurationError("Multipart chunk must be at least 5 MiB.")
        if not 1 <= self.presign_ttl_seconds <= _MAX_PRESIGN_SECONDS:
            raise StorageConfigurationError(
                "Presign TTL must be between 1 and 900 seconds."
            )
        if self.require_tls and self.allow_bucket_creation:
            raise StorageConfigurationError(
                "Bucket auto-creation is for development only."
            )

    @classmethod
    def from_settings(cls, settings) -> S3StorageConfig:
        return cls(
            endpoint_url=settings.S3_ENDPOINT_URL,
            public_endpoint_url=settings.S3_PUBLIC_ENDPOINT_URL,
            access_key_id=settings.S3_ACCESS_KEY_ID.get_secret_value(),
            secret_access_key=settings.S3_SECRET_ACCESS_KEY.get_secret_value(),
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
            return StorageObjectNotFoundError("Object not found.")
        if code in _CONFIG_CODES:
            return StorageConfigurationError("Storage is misconfigured.")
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
            raise StorageIntegrityError("Stored size does not match the uploaded file.")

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
        except StorageObjectNotFoundError:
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
                raise StorageIntegrityError(
                    "Promoted object does not match the original."
                )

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
            raise StorageConfigurationError("Bucket creation is disabled.")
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
