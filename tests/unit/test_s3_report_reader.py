"""The reports-bucket reader against a mocked S3.

The reader is the marketplace's only touchpoint with the scanner's reports
bucket: read-only, bounded, and key-checked. The artifact buckets are not
reachable through it at all — it is constructed for one bucket and knows no
others.
"""

from __future__ import annotations

import os

import boto3
import pytest
from moto import mock_aws

os.environ.setdefault("MOTO_S3_CUSTOM_ENDPOINTS", "http://rustfs.test:9000")

from app.infrastructure.storage.s3_report_reader import (  # noqa: E402
    S3ReportObjectReader,
)
from app.modules.software_management.domain.ports.storage import (  # noqa: E402
    StorageError,
    StorageFileNotFoundError,
)

ENDPOINT = "http://rustfs.test:9000"
REPORTS_BUCKET = "techpulse-reports"
REF = "reports/2026/12/abc"


def _s3():
    return boto3.client(
        "s3",
        endpoint_url=ENDPOINT,
        region_name="us-east-1",
        aws_access_key_id="ak",
        aws_secret_access_key="sk",
    )


@pytest.fixture
def reader():
    with mock_aws():
        _s3().create_bucket(Bucket=REPORTS_BUCKET)
        yield S3ReportObjectReader(
            endpoint_url=ENDPOINT,
            access_key_id="ak",
            secret_access_key="sk",
            bucket=REPORTS_BUCKET,
        )


class TestReads:
    def test_the_object_reads_back_unchanged(self, reader) -> None:
        _s3().put_object(Bucket=REPORTS_BUCKET, Key=REF, Body=b"signed report bytes")
        assert reader.read(REF) == b"signed report bytes"

    def test_a_missing_object_is_a_file_not_found(self, reader) -> None:
        with pytest.raises(StorageFileNotFoundError):
            reader.read(REF)

    def test_an_oversized_object_is_refused_before_being_buffered(self, reader) -> None:
        _s3().put_object(
            Bucket=REPORTS_BUCKET, Key=REF, Body=b"x" * (4 * 1024 * 1024 + 1)
        )
        with pytest.raises(StorageError, match="exceeds the allowed size"):
            reader.read(REF)

    @pytest.mark.parametrize(
        "ref",
        [
            "",
            "ref with space",
            "ref\x00null",
            "percent%20encoded",
            'quote"ref',
            "a" * 1025,
        ],
    )
    def test_a_reference_that_is_not_a_key_is_refused(self, reader, ref: str) -> None:
        """The contract's charset is checked before the reference becomes a key.

        Note what is *not* refused: ``../`` and similar spellings. S3 keys are
        flat strings with no path semantics, and the contract's charset allows
        ``.``, ``/``, ``:``, ``=`` and ``-`` — a ``../``-shaped reference is a
        key that does not exist, not a traversal. The check exists so a
        malformed reference from a buggy or hostile scanner never reaches the
        store, not to guard a filesystem.
        """
        with pytest.raises(StorageError, match="reference"):
            reader.read(ref)

    def test_a_dot_shaped_reference_is_a_key_like_any_other(self, reader) -> None:
        _s3().put_object(Bucket=REPORTS_BUCKET, Key="reports/../odd", Body=b"odd")
        assert reader.read("reports/../odd") == b"odd"


class TestConstruction:
    def test_a_missing_bucket_is_refused_at_construction(self) -> None:
        with pytest.raises(StorageError, match="not configured"):
            S3ReportObjectReader(
                endpoint_url=ENDPOINT,
                access_key_id="ak",
                secret_access_key="sk",
                bucket="",
            )

    def test_the_reader_never_signs_writes(self) -> None:
        """The reports bucket belongs to the scanner environment.

        The reader exposes exactly one operation. A marketplace identity that
        could write reports could forge verdicts, so the surface itself is the
        control — pinned here so an `upload`/`delete`/`presign` method added
        later fails a test instead of a review.
        """
        public = [
            name for name in vars(S3ReportObjectReader) if not name.startswith("_")
        ]
        assert public == ["read"], (
            f"the reader's public surface grew: {public}"
        )
