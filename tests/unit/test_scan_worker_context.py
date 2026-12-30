"""The scan relay worker composition: what gets built, and when it doesn't.

The worker pools get their dependencies from
``app.modules.scanning.infrastructure.scan_context``; these tests pin the
decisions that composition makes, because each one is a safety or correctness
choice rather than a plumbing detail:

* ``off`` disables the relay — workers start inert and durable rows wait;
* the fake scanner is reachable only through the explicit opt-in;
* the storage views prefer the worker identity and fall back to the API
  identity in development, visibly;
* the context carries exactly the keys the job functions read.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from app.core.config import settings
from app.modules.scanning.infrastructure.fake_scanner import FakeScannerClient
from app.infrastructure.storage.s3_report_reader import S3ReportObjectReader
from app.modules.scanning.infrastructure.http_scanner import HttpScannerClient
from app.modules.scanning.infrastructure import scan_context


@pytest.fixture(scope="module")
def mtls_files(tmp_path_factory):
    """A real self-signed key/cert pair: httpx loads them into an SSL context
    at construction, so dummy paths would fail before the assertion runs.
    The certificate signs itself, so it is its own CA."""
    directory = tmp_path_factory.mktemp("mtls")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "scanner-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2024, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2035, 1, 1, tzinfo=UTC))
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (directory / "ca.crt").write_bytes(pem)
    (directory / "client.crt").write_bytes(pem)
    (directory / "client.key").write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return str(directory / "client.key"), str(directory / "client.crt"), str(directory / "ca.crt")


@pytest.fixture(scope="module")
def report_public_key_file(tmp_path_factory) -> str:
    """A real Ed25519 public key in PEM form — the shape the scanner signs
    reports with and the composition loads from SCANNER_REPORT_PUBLIC_KEY."""
    path = tmp_path_factory.mktemp("report-key") / "scanner_public.pem"
    private = Ed25519PrivateKey.generate()
    path.write_bytes(
        private.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return str(path)


def _settings(**overrides) -> SimpleNamespace:
    base = dict(
        SCANNER_INTEGRATION_MODE="off",
        SCANNER_ALLOW_FAKE=False,
        SCANNER_VENDOR="default",
        SCANNER_ENDPOINT_URL="",
        SCANNER_MTLS_CERT_FILE="",
        SCANNER_MTLS_KEY_FILE="",
        SCANNER_MTLS_CA_FILE="",
        SCANNER_REPORT_PUBLIC_KEY="",
        S3_ENDPOINT_URL="http://localhost:9000",
        S3_PUBLIC_ENDPOINT_URL="",
        S3_ACCESS_KEY_ID="api-key",
        S3_SECRET_ACCESS_KEY="api-secret",
        S3_WORKER_ACCESS_KEY_ID="",
        S3_WORKER_SECRET_ACCESS_KEY="",
        S3_REGION="us-east-1",
        S3_BUCKET_QUARANTINE="techpulse-quarantine",
        S3_BUCKET_PUBLISHED="techpulse-published",
        S3_BUCKET_REPORTS="techpulse-reports",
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
        S3_AUTO_CREATE_BUCKETS=False,
        is_production=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


class _RecordingS3:
    """Stands in for S3Storage and records the config it was built with."""

    last_config = None

    def __init__(self, config) -> None:
        _RecordingS3.last_config = config


class TestRelayEnabled:
    def test_off_without_the_opt_in_disables_the_relay(self) -> None:
        assert scan_context.relay_is_enabled(_settings()) is False

    def test_off_with_the_opt_in_runs_against_the_fake(self) -> None:
        assert scan_context.relay_is_enabled(_settings(SCANNER_ALLOW_FAKE=True)) is True

    @pytest.mark.parametrize("mode", ["shadow", "enforce"])
    def test_any_active_mode_enables_the_relay(self, mode: str) -> None:
        assert scan_context.relay_is_enabled(_settings(SCANNER_INTEGRATION_MODE=mode)) is True


class TestScannerClient:
    def test_the_opt_in_builds_the_fake(self) -> None:
        scanner = scan_context.build_scanner_client(_settings(SCANNER_ALLOW_FAKE=True))
        assert isinstance(scanner, FakeScannerClient)

    @pytest.mark.parametrize("vendor", ["fake", "local", "FAKE"])
    def test_a_vendor_naming_the_fake_builds_the_fake(self, vendor: str) -> None:
        scanner = scan_context.build_scanner_client(_settings(SCANNER_VENDOR=vendor))
        assert isinstance(scanner, FakeScannerClient)

    def test_anything_else_builds_the_mtls_http_client(
        self, mtls_files, report_public_key_file
    ) -> None:
        key_file, cert_file, ca_file = mtls_files
        scanner = scan_context.build_scanner_client(
            _settings(
                SCANNER_INTEGRATION_MODE="enforce",
                SCANNER_ENDPOINT_URL="https://scanner.example.test",
                SCANNER_MTLS_CERT_FILE=cert_file,
                SCANNER_MTLS_KEY_FILE=key_file,
                SCANNER_MTLS_CA_FILE=ca_file,
                SCANNER_REPORT_PUBLIC_KEY=report_public_key_file,
            )
        )
        assert isinstance(scanner, HttpScannerClient)

    def test_a_missing_report_public_key_fails_startup(self, mtls_files) -> None:
        """A worker that cannot verify reports must not start, not degrade."""
        key_file, cert_file, ca_file = mtls_files
        with pytest.raises(RuntimeError, match="could not be read"):
            scan_context.build_scanner_client(
                _settings(
                    SCANNER_INTEGRATION_MODE="enforce",
                    SCANNER_ENDPOINT_URL="https://scanner.example.test",
                    SCANNER_MTLS_CERT_FILE=cert_file,
                    SCANNER_MTLS_KEY_FILE=key_file,
                    SCANNER_MTLS_CA_FILE=ca_file,
                    SCANNER_REPORT_PUBLIC_KEY="/nonexistent/scanner_public.pem",
                )
            )

    def test_a_non_ed25519_report_key_is_refused(
        self, mtls_files, tmp_path
    ) -> None:
        """An RSA public key PEM loads fine as a key — and is the wrong key.

        The scanner signs reports with Ed25519; anything else means the wrong
        secret was mounted, and failing at startup beats failing every report.
        """
        rsa_public = tmp_path / "rsa_public.pem"
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_public.write_bytes(
            rsa_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        with pytest.raises(RuntimeError, match="Ed25519"):
            scan_context.load_report_public_key(
                _settings(SCANNER_REPORT_PUBLIC_KEY=str(rsa_public))
            )

    def test_the_report_key_loads_as_ed25519(self, report_public_key_file) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = scan_context.load_report_public_key(
            _settings(SCANNER_REPORT_PUBLIC_KEY=report_public_key_file)
        )
        assert isinstance(key, Ed25519PublicKey)


class TestReportReader:
    def test_the_reader_targets_the_reports_bucket_on_the_worker_identity(
        self,
    ) -> None:
        reader = scan_context.build_report_reader(
            _settings(
                S3_WORKER_ACCESS_KEY_ID="worker-key",
                S3_WORKER_SECRET_ACCESS_KEY="worker-secret",
            )
        )
        assert isinstance(reader, S3ReportObjectReader)
        assert reader._bucket == "techpulse-reports"  # noqa: SLF001

    def test_without_worker_credentials_it_falls_back_to_the_api_identity(
        self,
    ) -> None:
        reader = scan_context.build_report_reader(_settings())
        assert reader._bucket == "techpulse-reports"  # noqa: SLF001


class TestStorageViews:
    def test_worker_credentials_prefer_the_worker_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(scan_context, "S3Storage", _RecordingS3)
        scan_context.build_storage_views(
            _settings(
                S3_WORKER_ACCESS_KEY_ID="worker-key",
                S3_WORKER_SECRET_ACCESS_KEY="worker-secret",
            )
        )
        assert _RecordingS3.last_config.access_key_id == "worker-key"

    def test_without_worker_credentials_it_falls_back_to_the_api_identity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(scan_context, "S3Storage", _RecordingS3)
        scan_context.build_storage_views(_settings())
        assert _RecordingS3.last_config.access_key_id == "api-key"


class TestContext:
    async def test_build_relay_context_carries_what_the_job_functions_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(scan_context, "S3Storage", _RecordingS3)
        closed = []

        class _Session:
            async def close(self) -> None:
                closed.append(True)

        def _factory() -> _Session:
            return _Session()

        ctx = scan_context.build_relay_context(
            _settings(SCANNER_ALLOW_FAKE=True), session_factory=_factory
        )

        for key in (
            "relay_enabled",
            "scan_metrics",
            "session",
            "scan_job_repository",
            "scan_orchestrator",
            "quarantine_store",
            "scanner",
            "artifact_lifecycle",
        ):
            assert key in ctx, f"the job functions read ctx[{key!r}]"
        assert ctx["relay_enabled"] is True
        assert isinstance(ctx["scanner"], FakeScannerClient)

        await scan_context.on_shutdown(ctx)
        assert closed == [True], "on_shutdown must release the worker session"


class TestStartupHooks:
    async def test_startup_declares_the_relay_off_without_building_anything(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = []
        monkeypatch.setattr(
            scan_context,
            "build_relay_context",
            lambda *a, **k: built.append(True) or {},
        )
        monkeypatch.setattr(settings, "SCANNER_INTEGRATION_MODE", "off")
        monkeypatch.setattr(settings, "SCANNER_ALLOW_FAKE", False)

        ctx: dict = {}
        await scan_context.on_startup(ctx)

        assert built == [], "an off relay must not build storage or scanner clients"
        assert ctx["relay_enabled"] is False
        assert "session" not in ctx

    async def test_startup_builds_the_context_when_enabled(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            scan_context, "build_relay_context", lambda *a, **k: {"relay_enabled": True}
        )
        monkeypatch.setattr(settings, "SCANNER_INTEGRATION_MODE", "shadow")
        monkeypatch.setattr(settings, "SCANNER_ALLOW_FAKE", False)

        ctx: dict = {}
        await scan_context.on_startup(ctx)

        assert ctx["relay_enabled"] is True
