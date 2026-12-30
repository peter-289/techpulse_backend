from __future__ import annotations

import asyncio
import logging
import unicodedata
from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.modules.scanning.domain.scan_job import ScanJob, ScanJobState
from app.modules.scanning.infrastructure.repository import ScanJobRepository
from app.modules.shared.enums import ArtifactStatus, SoftwareVisibility, VersionStatus
from app.modules.software_management.application.services.category_service import (
    CategoryService,
)
from app.modules.software_management.application.services.download_service import (
    DownloadService,
)
from app.modules.software_management.domain.entities.artifact import Artifact
from app.modules.software_management.domain.entities.software import Software
from app.modules.software_management.domain.entities.version import Version
from app.modules.software_management.domain.exceptions import (
    DownloadDeniedError,
    InvalidSemVerError,
    SoftwareAccessDeniedError,
    SoftwareDomainError,
    SoftwareNotFoundError,
)
from app.modules.software_management.domain.ports.artifact_stager import (
    ArtifactStreamUpload,
    ArtifactUpload,
)
from app.modules.software_management.domain.ports.download_signer import (
    SignedDownloadUrl,
)
from app.modules.software_management.domain.ports.event_publisher import (
    DomainEventPublisher,
)
from app.modules.software_management.domain.ports.storage import Storage, StorageError
from app.modules.software_management.domain.ports.unit_of_work import (
    SoftwareManagementUnitOfWork,
)
from app.modules.software_management.domain.value_objects import (
    ArtifactBrowserItem,
    OwnedSoftwareCard,
    SemVer,
)

logger = logging.getLogger(__name__)


# TODO: Move to settings
# The upload service
MAX_ARTIFACTS_PER_VERSION = 20
MAX_ARTIFACT_BYTES = 2 * 1024**3
MAX_VERSION_BYTES = 4 * 1024**3
MAX_FILENAME_BYTES = 255
MAX_CONTENT_TYPE_LENGTH = 255
DEFAULT_CONTENT_TYPE = "application/octet-stream"


class SoftwareService:
    """Application service orchestrating software lifecycle use cases."""

    def __init__(
        self,
        *,
        download_service: DownloadService | None = None,
        storage: Storage | None = None,
        unit_of_work: SoftwareManagementUnitOfWork | None = None,
        category_service: CategoryService | None = None,
        event_publisher: DomainEventPublisher | None = None,
        scan_job_repository: ScanJobRepository | None = None,
        upload_max_size_bytes: int = MAX_ARTIFACT_BYTES,
    ) -> None:
        self._download_service = download_service
        self._storage = storage
        self._uow = unit_of_work
        self._category_service = category_service
        self._event_publisher = event_publisher
        self._scan_job_repository = scan_job_repository
        self._upload_max_size_bytes = upload_max_size_bytes

    @property
    def repository(self):
        """The repository the search path uses.

        A test seam, and a narrow one. Every method on this service reads
        ``self._uow.software_repo`` directly, so assigning this property does *not*
        redirect them -- it only affects callers that go through the property, which
        today means the ``/search`` route. It is left as-is because removing it would
        mean rewiring the router to reach into ``_uow``, which is worse.
        """
        override = getattr(self, "_repository_override", None)
        if override is not None:
            return override
        return self._uow.software_repo

    @repository.setter
    def repository(self, value) -> None:
        self._repository_override = value

    async def list_visible(
        self,
        *,
        user_id: UUID,
        is_admin: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[OwnedSoftwareCard], int]:
        """List software visible to the caller.

        The ``is_admin`` switch is deliberately ignored here. Every caller of this
        method wants "my software" -- including the two admin routes, which used to
        rely on it for "everything" and therefore returned only the admin's own
        rows. Use :meth:`list_all` for the moderation view.
        """
        async with self._uow.read_only():
            return await self._uow.software_repo.list_owned(
                owner_id=user_id,
                limit=limit,
                offset=offset,
            )

    async def list_all(self, *, limit: int = 100, offset: int = 0) -> list[Software]:
        """List every package on the platform, as aggregates.

        Returns full ``Software`` entities rather than the flat card projection,
        because the moderation views need the versions and download counts that
        only the aggregate carries.
        """
        async with self._uow.read_only():
            return await self._uow.software_repo.list_all(limit=limit, offset=offset)

    async def review_admin(
        self, *, software_id: UUID, action: str, actor_id: UUID
    ) -> Software:
        """Apply an administrator moderation decision through the aggregate."""
        software = await self.get(software_id)
        normalized = action.strip().lower()
        if normalized == "approve":
            raise SoftwareDomainError(
                "Administrator approval cannot publish software. Publication "
                "requires a verified Safe scanner report."
            )
        elif normalized in {"reject", "archive"}:
            software.archive()
        elif normalized in {"quarantine", "suspend"}:
            software.suspend()
        elif normalized == "restore":
            software.restore()
        elif normalized == "delete":
            software.mark_deleted(actor_id=actor_id)
        else:
            raise SoftwareDomainError(f"Unsupported moderation action: {action}")
        async with self._uow:
            saved = await self._uow.software_repo.save(software)
        await self._dispatch_events(software)
        return software

    async def summary_for_user(self, user_id: UUID) -> tuple[int, int, int, int]:
        async with self._uow.read_only():
            return await self._uow.software_repo.summary_owned(user_id)

    async def list_artifacts(
        self,
        *,
        user_id: UUID,
        limit: int = 50,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> list[ArtifactBrowserItem]:
        async with self._uow.read_only():
            return await self._uow.software_repo.list_artifacts(
                viewer_id=user_id,
                limit=limit,
                software_id=software_id,
                version_id=version_id,
                artifact_id=artifact_id,
                status=status,
                search=search,
            )

    async def get(self, software_id: UUID) -> Software:
        """Load a software aggregate by id.

        Raises:
            SoftwareNotFoundError: If no software has that id.
        """
        async with self._uow.read_only():
            software = await self._uow.software_repo.get(software_id)
        if software is None:
            raise SoftwareNotFoundError("Software not found.")
        return software

    async def list_versions(
        self, *, software_id: UUID, user_id: UUID, limit: int
    ) -> list[Version]:
        """List all versions of a software.

        Returns domain entities; the API layer renders them. Returning the
        Pydantic read model from here would make the use-case depend on the wire
        format it happens to be delivered over.
        """
        async with self._uow.read_only():
            software = await self._uow.software_repo.get(software_id=software_id)
        if software is None:
            raise SoftwareNotFoundError("Software not found.")
        if not software.is_owned_by(user_id) and not software.is_public():
            raise SoftwareAccessDeniedError("You do not have access to this software.")

        return list(software.versions[:limit])

    async def get_version(
        self, *, software_id: UUID, version_number: str, user_id: UUID
    ) -> Version:
        software = await self.get(software_id)
        if not software.is_owned_by(user_id) and not software.is_public():
            raise SoftwareAccessDeniedError("You do not have access to this software.")
        return software.get_version_by_semver(SemVer.parse(version_number))

    async def upload_package(
        self,
        *,
        user_id: UUID,
        category_id: UUID,
        name: str,
        description: str,
        version_number: str,
        visibility: SoftwareVisibility,
        price_cents: int = 0,
        currency: str = "KES",
        artifacts: Sequence[ArtifactUpload | ArtifactStreamUpload],
        release_notes: str = "",
    ) -> tuple[Software, Version]:
        """Create a software package and queue every artifact for scanning.

        Upload commits quarantine metadata and durable scan jobs in one
        transaction. Publication is never performed by the upload request; only
        the verified scan/promotion flow may activate an artifact.

        Returns:
            The new aggregate and the version created alongside it.

        Raises:
            SoftwareDomainError: If no artifacts were supplied or storage is unset.
            InvalidCurrencyError: If ``currency`` is not a supported ISO 4217 code.
        """
        uploads = self._validate_uploads(artifacts)
        semver = SemVer.parse(version_number)

        if self._storage is None:
            raise SoftwareDomainError("Storage is not configured.")

        if self._category_service is not None:
            await self._category_service.get(category_id)

        software = Software.create(
            name=name.strip(),
            description=description.strip(),
            owner_id=user_id,
            category_id=category_id,
            visibility=visibility,
            price_cents=price_cents,
            currency=currency,
        )
        version = Version(
            id=uuid4(),
            software_id=software.id,
            number=semver,
            release_notes=release_notes.strip() or "Initial upload",
            status=VersionStatus.DRAFT,
            lock_version=0,
        )
        return await self._persist_version_with_artifacts(
            software=software,
            version=version,
            artifacts=uploads,
        )

    async def upload_version(
        self,
        *,
        software_id: UUID,
        user_id: UUID,
        version_number: str,
        release_notes: str,
        artifacts: Sequence[ArtifactUpload | ArtifactStreamUpload],
        is_admin: bool = False,
    ) -> Version:
        uploads = tuple(artifacts)
        if not uploads:
            raise SoftwareDomainError("At least one artifact is required.")
        if self._storage is None:
            raise SoftwareDomainError("Storage is not configured.")

        software = await self.require_owner(
            software_id=software_id,
            user_id=user_id,
            is_admin=is_admin,
        )
        version = Version(
            id=uuid4(),
            software_id=software.id,
            number=SemVer.parse(version_number),
            release_notes=release_notes.strip() or "Version upload",
            status=VersionStatus.DRAFT,
            lock_version=0,
        )
        _, persisted_version = await self._persist_version_with_artifacts(
            software=software,
            version=version,
            artifacts=uploads,
        )
        return persisted_version

    async def _persist_version_with_artifacts(
        self,
        *,
        software: Software,
        version: Version,
        artifacts: Sequence[ArtifactUpload | ArtifactStreamUpload],
    ) -> tuple[Software, Version]:
        """Store the files, attach them to the aggregate, and commit.

        Cleanup is tied to ``committed``, not to the exception type, so it also
        runs when the request is cancelled (``CancelledError`` is not an
        ``Exception``). It is shielded so a second cancellation cannot interrupt
        it half way.
        """
        stored_keys: list[str] = []
        committed = False
        total_bytes = 0
        try:
            for uploaded in artifacts:
                artifact = await self._process_artifact(
                    version=version,
                    software=software,
                    uploaded=uploaded,
                    stored_keys=stored_keys,
                )
                total_bytes += artifact.size_bytes
                if total_bytes >= MAX_VERSION_BYTES:
                    raise SoftwareDomainError("Combined artifacts size too large.")
                software.add_artifact_to_version(version=version, artifact=artifact)

            software.add_version(version)

            async with self._uow:
                await self._uow.software_repo.save(software)
                if self._scan_job_repository is not None:
                    for artifact in version.artifacts:
                        await self._enqueue_scan_job(
                            software=software,
                            version=version,
                            artifact=artifact,
                        )
            committed = True
        except BaseException:
            if not committed:
                await asyncio.shield(self._clean_storage(stored_keys))
            raise

        # Dispatch only after the transaction has committed. The aggregate
        # recorded these facts as they happened, but until the commit lands they
        # are only true in memory, and a rollback would take them back.
        await self._dispatch_events(software)
        return software, version

    async def _enqueue_scan_job(
        self, *, software: Software, version: Version, artifact: Artifact
    ) -> ScanJob:
        """Create the durable relay job in the artifact transaction."""
        expected_etag: str | None = None
        stat = getattr(self._storage, "stat", None)
        if stat is not None:
            stored = await asyncio.to_thread(stat, storage_key=artifact.storage_key)
            expected_etag = getattr(stored, "etag", None)
        now = datetime.now(UTC)
        job = ScanJob(
            id=uuid4(),
            artifact_id=artifact.id,
            version_id=version.id,
            software_id=software.id,
            attempt=1,
            idempotency_key=f"{artifact.id}:1",
            object_key=artifact.storage_key,
            expected_sha256=artifact.sha256,
            expected_size=artifact.size_bytes,
            expected_etag=expected_etag,
            platform="linux",
            declared_filename=artifact.filename,
            priority=0,
            state=ScanJobState.QUEUED,
            scanner_job_id=None,
            submitted_at=None,
            last_polled_at=None,
            next_poll_at=None,
            completed_at=None,
            verdict=None,
            risk_score=None,
            report_ref=None,
            report_sha256=None,
            scanner_version=None,
            rules_version=None,
            model_version=None,
            error_code=None,
            error_detail=None,
            promoted_at=None,
            created_at=now,
            updated_at=now,
        )
        await self._scan_job_repository.add(job)
        return job

    async def update_pricing(
        self,
        *,
        software_id: UUID,
        user_id: UUID,
        price_cents: int,
        currency: str,
        is_admin: bool = False,
    ) -> Software:
        software = await self.require_owner(
            software_id=software_id,
            user_id=user_id,
            is_admin=is_admin,
        )
        software.update_pricing(price_cents=price_cents, currency=currency)
        async with self._uow:
            await self._uow.software_repo.save(software)
        await self._dispatch_events(software)
        return software

    async def require_owner(
        self,
        *,
        software_id: UUID,
        user_id: UUID,
        is_admin: bool = False,
    ) -> Software:
        async with self._uow.read_only():
            software = await self._uow.software_repo.get(software_id)
        if software is None:
            raise SoftwareNotFoundError("Software not found.")
        if not is_admin and not software.is_owned_by(user_id):
            raise SoftwareAccessDeniedError(
                "Only the owner or an admin can modify this software."
            )
        return software

    async def download_url(
        self,
        *,
        software_id: UUID,
        version_number: str,
        user_id: UUID,
    ) -> SignedDownloadUrl:
        """Authorize a whole-version download, then sign it.

        The access rules are enforced here *and* again in
        :meth:`DownloadService.create_download_url`. That is deliberate: this
        service is the first gate and must refuse before touching the download
        service at all, and the download service owns the invariant because it is
        also reachable directly from the ``download_version`` route. Two callers,
        two enforcement points, one documented rule.
        """
        software = await self.get(software_id)
        try:
            SemVer.parse(version_number)
        except InvalidSemVerError as exc:
            raise SoftwareDomainError(
                f"Invalid version format: {version_number}"
            ) from exc

        await self._assert_download_allowed(software=software, user_id=user_id)

        return await self._download_service.create_download_url(
            software_id=software.id,
            version_number=version_number,
            user_id=user_id,
        )

    async def _assert_download_allowed(
        self, *, software: Software, user_id: UUID
    ) -> None:
        """Refuse unless the caller may download ``software``.

        A purchase satisfies the requirement for paid software; ownership satisfies
        it for anything private. Neither implies access on its own, so both checks
        are needed -- and a free-but-private package needs ownership, which the
        purchase branch alone would have let through.
        """
        has_purchase = await self.has_purchase(software_id=software.id, user_id=user_id)
        if software.is_owned_by(user_id):
            return
        if software.requires_payment() and not has_purchase:
            raise DownloadDeniedError(
                "A purchase is required to download this software."
            )
        if not software.is_public() and not has_purchase:
            raise SoftwareAccessDeniedError("This software is not public.")

    async def download_artifact_url(
        self,
        *,
        software_id: UUID,
        version_number: str,
        artifact_id: UUID,
        user_id: UUID,
    ) -> SignedDownloadUrl:
        """Authorize a single-artifact download and sign it.

        Access is refused here before the download service is reached, and the
        downloadable-state rule is additionally enforced by
        :meth:`DownloadService.create_artifact_download_url`. This method's own
        copy of the rules previously omitted ``is_downloadable``, so a revoked
        release stayed downloadable through this route while the version endpoint
        honoured the revocation.
        """
        software = await self.get(software_id)
        try:
            SemVer.parse(version_number)
        except InvalidSemVerError as exc:
            raise SoftwareDomainError(
                f"Invalid version format: {version_number}"
            ) from exc

        await self._assert_download_allowed(software=software, user_id=user_id)

        return await self._download_service.create_artifact_download_url(
            software_id=software.id,
            version_number=version_number,
            artifact_id=artifact_id,
            user_id=user_id,
        )

    async def deprecate_version(
        self,
        *,
        software_id: UUID,
        version_number: str,
        user_id: UUID,
        is_admin: bool = False,
    ) -> Version:
        software = await self.require_owner(
            software_id=software_id,
            user_id=user_id,
            is_admin=is_admin,
        )
        semver = SemVer.parse(version_number)
        version = software.get_version_by_semver(semver)
        software.deprecate_version(version.id)
        async with self._uow:
            await self._uow.software_repo.save(software)
        await self._dispatch_events(software)
        return version

    async def revoke_version(
        self,
        *,
        software_id: UUID,
        version_number: str,
        user_id: UUID,
        is_admin: bool = False,
    ) -> Version:
        software = await self.require_owner(
            software_id=software_id,
            user_id=user_id,
            is_admin=is_admin,
        )
        semver = SemVer.parse(version_number)
        version = software.get_version_by_semver(semver)
        software.revoke_version(version.id)
        async with self._uow:
            await self._uow.software_repo.save(software)
        # Dispatched like every other mutator: a revocation is what you do when a
        # release turns out to be unsafe, so subscribers have to hear about it.
        await self._dispatch_events(software)
        return version

    async def archive_version(
        self,
        *,
        software_id: UUID,
        version_number: str,
        user_id: UUID,
        is_admin: bool = False,
    ) -> Version:
        software = await self.require_owner(
            software_id=software_id,
            user_id=user_id,
            is_admin=is_admin,
        )
        version = software.get_version_by_semver(SemVer.parse(version_number))
        software.archive_version(version.id)
        async with self._uow:
            await self._uow.software_repo.save(software)
        await self._dispatch_events(software)
        return version

    async def has_purchase(self, *, software_id: UUID, user_id: UUID) -> bool:
        async with self._uow.read_only():
            return await self._uow.software_repo.has_purchase(
                software_id=software_id, user_id=user_id
            )

    async def _dispatch_events(self, software: Software) -> None:
        """Hand the aggregate's pending events to the outbound publisher.

        A delivery failure is logged rather than raised: by this point the
        transaction has committed, so the business operation succeeded. Raising
        here would report a committed upload as failed, and the caller would
        retry a change that had already been applied.
        """
        events = software.pull_events()
        if not events or self._event_publisher is None:
            return
        try:
            await self._event_publisher.publish(events)
        except Exception:
            logger.exception("Failed to dispatch %d domain event(s)", len(events))

    # Process artifact
    async def _process_artifact(
        self,
        *,
        version: Version,
        software: Software,
        uploaded: ArtifactUpload | ArtifactStreamUpload,
        stored_keys: list[str],
    ) -> Artifact:
        filename = self._sanitize_filename(uploaded.filename)
        content_type = uploaded.content_type or DEFAULT_CONTENT_TYPE
        self._validate_content_type(content_type)

        artifact_id = uuid4()

        storage_key = f"software/{software.id}/versions/{version.id}/{artifact_id}"

        stored_keys.append(storage_key)
        if isinstance(uploaded, ArtifactStreamUpload):
            try:
                stored = await asyncio.to_thread(
                    self._storage.save_stream,
                    storage_key=storage_key,
                    source=uploaded.stream,
                    max_size_bytes=self._upload_max_size_bytes,
                )
            except StorageError as exc:
                raise SoftwareDomainError(
                    "Uploaded artifact could not be stored."
                ) from exc
            artifact_sha256 = stored.sha256
            artifact_size = stored.size_bytes
        else:
            await asyncio.to_thread(
                self._storage.save,
                storage_key=storage_key,
                source_path=uploaded.temp_path,
            )
            artifact_sha256 = uploaded.sha256
            artifact_size = uploaded.size_bytes
        if not artifact_sha256:
            raise SoftwareDomainError("Storage did not return an artifact checksum.")

        artifact = Artifact(
            id=artifact_id,
            version_id=version.id,
            storage_key=storage_key,
            sha256=artifact_sha256,
            size_bytes=artifact_size,
            mime_type=content_type,
            filename=filename,
            status=ArtifactStatus.SCAN_PENDING,
            created_at=version.created_at,
            updated_at=version.updated_at,
        )
        return artifact

    #### Cleanup
    async def _clean_storage(self, storage_keys: Sequence[str]) -> None:
        """Cleanup storage keys left by cancelled or failed transactions"""
        for storage_key in reversed(storage_keys):
            try:
                # TODO: register function to a worker
                await asyncio.to_thread(self._storage.delete, storage_key=storage_key)
            except Exception:
                logger.info("Failed to cleanup artifact %s", storage_key)

    def _validate_uploads(
        self, uploads: Sequence[ArtifactUpload | ArtifactStreamUpload]
    ) -> tuple[ArtifactUpload | ArtifactStreamUpload, ...]:
        """Validate artifacts uploads"""
        uploads = tuple(uploads)
        if not uploads:
            raise SoftwareDomainError("At least one artifact is required.")
        if len(uploads) >= MAX_ARTIFACTS_PER_VERSION:
            raise SoftwareDomainError(
                f"An artifact can have atmost {MAX_ARTIFACTS_PER_VERSION} artifacts."
            )

        seen_names: set[str] = set()
        total_bytes = 0

        for upload in uploads:
            if isinstance(upload, ArtifactStreamUpload):
                # Size is bounded by the storage adapter while it consumes the
                # request stream; no route-level staging read is required.
                upload_size = 0
            else:
                if upload.size_bytes <= 0:
                    raise SoftwareDomainError("Uploaded file is empty.")
                if upload.size_bytes >= self._upload_max_size_bytes:
                    raise SoftwareDomainError("Uploaded file too large.")
                upload_size = upload.size_bytes
            total_bytes += upload_size

            name_key = self._sanitize_filename(upload.filename).casefold()
            if name_key in seen_names:
                raise SoftwareDomainError(
                    "Artifacts filenames must be unique within a version."
                )
            seen_names.add(name_key)

        if total_bytes >= MAX_VERSION_BYTES:
            raise SoftwareDomainError("Combined artifacts size too large.")

        return uploads

    @staticmethod
    def _validate_content_type(content_type: str) -> None:
        if len(content_type) > MAX_CONTENT_TYPE_LENGTH:
            raise SoftwareDomainError("Content type is too long.")

    @staticmethod
    def _sanitize_filename(filename: str) -> str:
        """Return a safe display name, or raise.

        Keeps only the last path segment (for both ``/`` and ``\\`` separators),
        normalizes Unicode, and rejects control and format characters. The format
        category (``Cf``) covers bidirectional overrides such as U+202E, which are
        used to make ``evil\\u202Efdp.exe`` display as ``evilexe.pdf``.
        """
        name = unicodedata.normalize("NFC", filename or "")
        name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if not name or name in {".", ".."}:
            raise SoftwareDomainError("Unsafe artifact filename.")
        if any(unicodedata.category(char) in {"Cc", "Cf"} for char in name):
            raise SoftwareDomainError("Artifact filename contains invalid characters.")
        if len(name.encode("utf-8")) > MAX_FILENAME_BYTES:
            raise SoftwareDomainError("Filename is too long.")
        return name
