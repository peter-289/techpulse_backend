"""Read-only access to the scanner's private reports bucket.

The reports bucket belongs to the scanner environment: the scanner writes
signed report objects, the marketplace reads them with a read-only identity
and never signs, writes, or touches the artifact buckets. This reader exists
so the scanning adapter can fetch the bytes it verifies — nothing else.

Synchronous by design, like the other storage adapters; callers wrap it with
``asyncio.to_thread``. The size ceiling mirrors the scanner contract's report
limit so an oversized object is refused here rather than buffered whole for
the verifier to reject.
"""

from __future__ import annotations

import logging
import re

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.modules.software_management.domain.ports.storage import (
    StorageError,
    StorageFileNotFoundError,
)

logger = logging.getLogger(__name__)

__all__ = ["S3ReportObjectReader"]

#: The contract's report_ref shape (OpenAPI: ^[A-Za-z0-9/_:.=-]+$). A reference
#: is the scanner's output, but it becomes an S3 key here, so it is checked
#: before it is used.
_REPORT_REF = re.compile(r"\A[A-Za-z0-9/_:.=-]{1,1024}\Z")

#: The scanner contract's maximum report size; the verifier enforces the same
#: limit on the bytes it is given. Read one byte past it so an oversized
#: object is detected without buffering all of it.
_MAX_REPORT_BYTES = 4 * 1024 * 1024

_NOT_FOUND_CODES = {"404", "NoSuchKey", "NotFound"}


class S3ReportObjectReader:
    def __init__(
        self,
        *,
        endpoint_url: str,
        access_key_id: str,
        secret_access_key: str,
        bucket: str,
        region: str = "us-east-1",
        addressing_style: str = "path",
        verify_tls: bool | str = True,
    ) -> None:
        if not bucket:
            raise StorageError("The reports bucket is not configured.")
        self._bucket = bucket
        self._client = boto3.session.Session().client(
            "s3",
            endpoint_url=endpoint_url,
            region_name=region,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            verify=verify_tls,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": addressing_style},
                # Same posture as the artifact adapter: S3-compatible stores
                # may reject the default CRC behaviour of boto3 >= 1.36.
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def read(self, report_ref: str) -> bytes:
        """Return the signed report object's bytes, bounded and key-checked."""
        if not _REPORT_REF.fullmatch(report_ref or ""):
            raise StorageError("Invalid scanner report reference.")
        try:
            body = self._client.get_object(
                Bucket=self._bucket, Key=report_ref
            )["Body"]
            data = body.read(_MAX_REPORT_BYTES + 1)
        except StorageError:
            raise
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in _NOT_FOUND_CODES:
                raise StorageFileNotFoundError(
                    "Scanner report object not found."
                ) from exc
            # Messages never carry the endpoint, credentials, or the reference.
            logger.warning("reports read failed: code=%s", code)
            raise StorageError("Scanner report could not be read.") from exc
        except BotoCoreError as exc:
            logger.warning("reports read failed: %s", type(exc).__name__)
            raise StorageError("Scanner report could not be read.") from exc
        if len(data) > _MAX_REPORT_BYTES:
            raise StorageError("Scanner report exceeds the allowed size.")
        return data
