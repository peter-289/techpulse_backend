"""Wiring for the software management context.

Moved out of ``app/modules/shared/dependencies.py`` in Phase 7b. Every provider
here is software management's to answer for: which storage area an operation
addresses, who signs a download URL, and which use cases the routers depend on.
The configuration is read from the environment *here*, at the composition root,
so the services receive value objects and ports and cannot see ``app.core``.

``app/modules/shared/container.py`` builds the storage adapter and the signer,
because both are process-wide singletons shared with the scanning workers.
Nothing here imports the context's own modules lazily, so no :pep:`562`
``__getattr__`` is needed -- see
``app/modules/software_management/__init__.py`` for the cycle that one exists to
avoid.
"""

from __future__ import annotations

from fastapi import Depends

from app.core.config import settings
from app.infrastructure.database.unit_of_work import UnitOfWork
from app.infrastructure.events.logging_event_publisher import (
    LoggingDomainEventPublisher,
)
from app.modules.shared.container import (
    artifact_promoter,
    published_store,
    quarantine_store,
    signer,
)
from app.modules.shared.dependencies import get_unit_of_work
from app.modules.software_management.application.services.category_service import (
    CategoryService,
)
from app.modules.software_management.application.services.download_service import (
    DownloadService,
)
from app.modules.software_management.application.services.software_service import (
    SoftwareService,
)
from app.modules.software_management.domain.ports.download_signer import (
    DownloadSigner,
)
from app.modules.software_management.domain.ports.event_publisher import (
    DomainEventPublisher,
)
from app.modules.software_management.domain.ports.storage import (
    ArtifactPromoter,
    PublishedStore,
    QuarantineStore,
)
from app.modules.scanning.application.intake import ScanJobIntake
from app.modules.scanning.infrastructure.repository import ScanJobRepository


# === GET QUARANTINE STORAGE (uploads land here) ===
def get_quarantine_store() -> QuarantineStore:
    return quarantine_store


# === GET PUBLISHED STORAGE (downloads are served from here) ===
def get_published_store() -> PublishedStore:
    return published_store


# === GET THE ARTIFACT PROMOTER (verified Safe verdict -> published) ===
def get_artifact_promoter() -> ArtifactPromoter:
    return artifact_promoter


# === GET HMAC SIGNER ===
def get_signer() -> DownloadSigner:
    return signer


# === GET DOMAIN EVENT PUBLISHER ===
event_publisher = LoggingDomainEventPublisher()


def get_event_publisher() -> DomainEventPublisher:
    return event_publisher


# === GET CATEGORY SERVICE ===
def get_category_service(
    unit_of_work: UnitOfWork = Depends(get_unit_of_work),
) -> CategoryService:
    return CategoryService(unit_of_work=unit_of_work)


# === GET DOWNLOAD SERVICE ===
def get_download_service(
    signer: DownloadSigner = Depends(get_signer),
    unit_of_work: UnitOfWork = Depends(get_unit_of_work),
    published: PublishedStore = Depends(get_published_store),
) -> DownloadService:
    return DownloadService(uow=unit_of_work, url_signer=signer, published_store=published)


# === GET SOFTWARE SERVICE ===
def get_software_service(
    download_service: DownloadService = Depends(get_download_service),
    quarantine: QuarantineStore = Depends(get_quarantine_store),
    unit_of_work: UnitOfWork = Depends(get_unit_of_work),
    category_service: CategoryService = Depends(get_category_service),
    event_publisher: DomainEventPublisher = Depends(get_event_publisher),
) -> SoftwareService:
    # The scanning context's intake satisfies this context's ScanJobQueue
    # port structurally; the composition root is where the two are named
    # together, which is the only place both may be imported from.
    scan_job_queue = ScanJobIntake(store=ScanJobRepository(unit_of_work.session))
    return SoftwareService(
        download_service=download_service,
        quarantine_store=quarantine,
        unit_of_work=unit_of_work,
        category_service=category_service,
        event_publisher=event_publisher,
        scan_job_queue=scan_job_queue,
        upload_max_size_bytes=settings.PACKAGE_UPLOAD_MAX_SIZE_BYTES,
    )
