"""Composition for the scan relay worker pools.

The arq settings classes in ``workers.py`` (this package) need dependencies
that live as long as the worker process, not the job: a durable job repository
on a session the worker owns, the orchestrator, the quarantine view of the
storage adapter, and a scanner client. This module builds them once per process
and hands them to arq through ``on_startup``; the job functions stay thin.

The composition lives inside the scanning context because it is an adapter
concern of that context: ``app/workers`` is not a bounded context, and the
layer rules give it no standing to import a context's domain — a worker module
under ``app/workers`` could not name ``ScanJobState`` or the scanner ports
without an R2 violation. Keeping the pools here puts the worker code in the
module whose domain it operates on.

PostgreSQL is the source of truth for every claim and lease; Redis only
carries wake-ups. A worker that loses its Redis connection changes nothing
about correctness — ``reconcile_scan_jobs`` rebuilds wake-ups from the durable
rows, and a wake-up that arrives for a job nobody should claim is refused by
the claim itself.

Two constraints shape this module:

* **One job at a time per worker process** (``max_jobs = 1`` on every relay
  pool). The session, repository and unit of work are shared for the process
  lifetime, which is safe only while jobs run serially; throughput comes from
  replicas, not from concurrency inside one.
* **``SCANNER_INTEGRATION_MODE=off`` disables the relay.** Jobs accumulate in
  PostgreSQL and artifacts stay ``SCAN_PENDING`` — fail-closed, which is the
  safe direction. ``SCANNER_ALLOW_FAKE`` is the explicit development opt-in
  that runs the pipeline against the deterministic fake scanner; production
  rejects both (see ``AppSettings``).

The storage views are built on the worker's own S3 identity when one is
configured (quarantine reads and promotion rights, never published-download
signing); development without worker credentials falls back to the API
identity, logged as the fallback it is.
"""

from __future__ import annotations

import logging

from app.core.config import settings
from app.infrastructure.database.db_setup import SessionLocal
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.infrastructure.events.logging_event_publisher import (
    LoggingDomainEventPublisher,
)
from app.infrastructure.storage.s3_storage import (
    S3ArtifactPromoter,
    S3QuarantineStore,
    S3Storage,
    S3StorageConfig,
)
from app.modules.scanning.application.orchestrator import ScanOrchestrator
from app.modules.scanning.domain.ports import ScannerClient
from app.modules.scanning.infrastructure.fake_scanner import FakeScannerClient
from app.modules.scanning.infrastructure.http_scanner import HttpScannerClient
from app.modules.scanning.infrastructure.metrics import ScanMetrics
from app.modules.scanning.infrastructure.report_verifier import StrictReportVerifier
from app.modules.scanning.infrastructure.repository import ScanJobRepository
from app.modules.software_management.application.services.artifact_lifecycle_service import (
    ArtifactLifecycleService,
)

logger = logging.getLogger(__name__)

__all__ = [
    "build_relay_context",
    "build_scanner_client",
    "build_storage_views",
    "on_shutdown",
    "on_startup",
    "relay_is_enabled",
]


def relay_is_enabled(settings_obj=settings) -> bool:
    """Whether the relay may run at all.

    ``off`` means no relay: jobs accumulate in PostgreSQL, artifacts stay
    ``SCAN_PENDING``, and the security views show them as queued — the
    fail-closed direction the marketplace has run in since the inline scanner
    was removed. ``SCANNER_ALLOW_FAKE`` is the explicit development opt-in
    that runs the pipeline against the fake scanner without a real endpoint.
    """
    return (
        settings_obj.SCANNER_INTEGRATION_MODE != "off"
        or settings_obj.SCANNER_ALLOW_FAKE
    )


def build_scanner_client(settings_obj=settings) -> ScannerClient:
    """The scanner the relay admits and uploads through.

    The fake is reachable only through the explicit opt-in (or a vendor naming
    it); production settings reject both before this runs. Everything else is
    the mTLS HTTP client, which requires the endpoint and certificate files
    the settings validator enforces for any non-off mode.
    """
    if settings_obj.SCANNER_ALLOW_FAKE or settings_obj.SCANNER_VENDOR.lower() in {
        "fake",
        "local",
    }:
        logger.warning(
            "[scan-worker] using the FAKE scanner client; it must never reach "
            "a real environment (SCANNER_ALLOW_FAKE / SCANNER_VENDOR)"
        )
        return FakeScannerClient()
    return HttpScannerClient(
        base_url=settings_obj.SCANNER_ENDPOINT_URL,
        cert_file=settings_obj.SCANNER_MTLS_CERT_FILE,
        key_file=settings_obj.SCANNER_MTLS_KEY_FILE,
        ca_file=settings_obj.SCANNER_MTLS_CA_FILE,
    )


def build_storage_views(settings_obj=settings):
    """The quarantine read view and the promoter, on the worker's identity.

    The relay needs quarantine reads and promotion rights only — it never
    signs published downloads, and it never touches the published bucket
    directly (the promoter does, under verification). ``from_worker_settings``
    builds the transfer-worker identity; when no worker credentials are
    configured (development), the API identity is used instead.
    """
    if settings_obj.S3_WORKER_ACCESS_KEY_ID and settings_obj.S3_WORKER_SECRET_ACCESS_KEY:
        config = S3StorageConfig.from_worker_settings(settings_obj)
    else:
        logger.warning(
            "[scan-worker] no S3 worker credentials configured; falling back to "
            "the API identity (development only — production requires distinct "
            "worker credentials)"
        )
        config = S3StorageConfig.from_settings(settings_obj)
    backend = S3Storage(config)
    return S3QuarantineStore(backend), S3ArtifactPromoter(backend)


def build_relay_context(settings_obj=settings, *, session_factory=None) -> dict:
    """Assemble the relay dependencies for one worker process.

    The session is created here and closed in :func:`on_shutdown`; every
    consumer (repository, unit of work) shares it for the process lifetime,
    which the pools' ``max_jobs = 1`` keeps safe. Tests may pass their own
    session factory; the scanner and storage views come from the settings.
    """
    session = (session_factory or SessionLocal)()
    repository = ScanJobRepository(session)
    quarantine_store, promoter = build_storage_views(settings_obj)
    scanner = build_scanner_client(settings_obj)
    lifecycle = ArtifactLifecycleService(
        unit_of_work=UnitOfWork(session),
        event_publisher=LoggingDomainEventPublisher(),
        promoter=promoter,
    )
    orchestrator = ScanOrchestrator(
        repository=repository,
        scanner=scanner,
        verifier=StrictReportVerifier(),
        lifecycle=lifecycle,
    )
    return {
        "relay_enabled": True,
        "scan_metrics": ScanMetrics(),
        "session": session,
        "scan_job_repository": repository,
        "scan_orchestrator": orchestrator,
        "quarantine_store": quarantine_store,
        "scanner": scanner,
        "artifact_lifecycle": lifecycle,
    }


def _disabled_context() -> dict:
    """The context used when the relay is switched off.

    Job functions gate on ``relay_enabled`` and return without touching
    PostgreSQL or Redis, so a worker started against an ``off`` configuration
    is inert rather than half-running: nothing claims, nothing enqueues, and
    the durable rows simply wait for the relay to be enabled.
    """
    return {"relay_enabled": False, "scan_metrics": ScanMetrics()}


async def on_startup(ctx: dict) -> None:
    """arq startup hook: build the relay dependencies, or declare the relay off."""
    if relay_is_enabled(settings):
        ctx.update(build_relay_context(settings))
        logger.info(
            "[scan-worker] relay enabled (mode=%s, vendor=%s, fake=%s)",
            settings.SCANNER_INTEGRATION_MODE,
            settings.SCANNER_VENDOR,
            settings.SCANNER_ALLOW_FAKE,
        )
    else:
        ctx.update(_disabled_context())
        logger.info(
            "[scan-worker] relay disabled (SCANNER_INTEGRATION_MODE=off); "
            "scan jobs will accumulate in PostgreSQL until it is enabled"
        )


async def on_shutdown(ctx: dict) -> None:
    """arq shutdown hook: release the scanner client and the worker session."""
    scanner = ctx.get("scanner")
    aclose = getattr(scanner, "aclose", None)
    if aclose is not None:
        await aclose()
    session = ctx.get("session")
    if session is not None:
        await session.close()
