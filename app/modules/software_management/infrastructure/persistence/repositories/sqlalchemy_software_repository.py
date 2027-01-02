from __future__ import annotations

from uuid import UUID, uuid4
import logging
from datetime import datetime, timezone


from sqlalchemy import or_, select, update, func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.modules.software_management.domain.ports.repositories.software_repository import ISoftwareRepository
from app.modules.software_management.domain.entities.software import Software
from app.modules.software_management.domain.value_objects import SoftwareCard, OwnedSoftwareCard
from app.modules.software_management.domain.value_objects import ArtifactBrowserItem
from app.modules.software_management.domain.exceptions import (
    RepositoryConflictError,
    RepositoryUnavailableError,
    SoftwareNotFoundError,
)
from app.modules.software_management.domain.entities.artifact import Artifact
from app.modules.software_management.domain.entities.version import Version
from app.modules.software_management.infrastructure.persistence.mappers.software_mapper import (
    software_to_entity,
    software_to_model,
)
from app.infrastructure.database.models.download_event import DownloadEventModel
from app.infrastructure.database.models.software import (
    SoftwareArtifactModel,
    SoftwareModel,
    SoftwareVersionModel,
)
from app.infrastructure.database.models.scan_job import ScanJobModel
from app.modules.shared.enums import SoftwareStatus, SoftwareVisibility, VersionStatus

# Logger setup
logger = logging.getLogger(__name__)

# Repository interface and implementation for software packages.
class SQLAlchemySoftwareRepository(ISoftwareRepository):
    def __init__(self, session: AsyncSession):
        self.session = session


    async def has_purchase(self, *, software_id: UUID, user_id: UUID) -> bool:
        """Always False, stated here rather than inherited from the port.

        There is no purchase table. The billing module that owned it was removed,
        and this repository never implemented the query, so the method was being
        answered by the port's ``...`` body — which returns ``None``, which is
        falsy, which was indistinguishable from "this user bought nothing".

        The answer happens to be correct today, because a purchase cannot be
        recorded, so nobody can be a buyer. It is written out rather than left to
        inheritance so that it is a decision at the adapter that owns the
        knowledge, and so that restoring a purchase model is a change to one
        method instead of a change to an authorization outcome nobody can
        currently observe. The port raises rather than defaulting, so an
        implementation that forgets this override is now loud.
        """
        return False

    async def list_artifacts(
        self,
        *,
        viewer_id: UUID,
        limit: int | None = 50,
        software_id: UUID | None = None,
        version_id: UUID | None = None,
        artifact_id: UUID | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> list[ArtifactBrowserItem]:
        """List the viewer's own artifacts with the latest durable scan state.

        Owner-only: this projection backs the workspace artifact list and the
        security scan views, both of which are private to their owner. Public
        visibility is a catalogue and download concern (``search_candidates``,
        ``list_marketplace``, ``download_url``) and never widened this query.
        """
        stmt = self._artifact_projection_statement(
            owner_id=str(viewer_id),
            software_id=software_id,
            version_id=version_id,
            artifact_id=artifact_id,
            status=status,
            search=search,
        )
        if limit is not None:
            stmt = stmt.limit(limit)
        try:
            return self._render_artifact_rows(await self.session.execute(stmt))
        except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
                "Failed to list artifact projections."
            ) from exc

    async def get_artifact_projection(
        self, *, artifact_id: UUID
    ) -> ArtifactBrowserItem | None:
        """One artifact's projection, owner filter omitted.

        Used only after the caller has established the viewer is an
        administrator (the security service's single-record read); see the
        port for why the authorization decision stays with the caller.
        """
        stmt = self._artifact_projection_statement(
            owner_id=None,
            software_id=None,
            version_id=None,
            artifact_id=artifact_id,
            status=None,
            search=None,
        ).limit(1)
        try:
            rows = self._render_artifact_rows(await self.session.execute(stmt))
            return rows[0] if rows else None
        except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
                "Failed to load artifact projection."
            ) from exc

    def _artifact_projection_statement(
        self,
        *,
        owner_id: str | None,
        software_id: UUID | None,
        version_id: UUID | None,
        artifact_id: UUID | None,
        status: str | None,
        search: str | None,
    ):
        """The shared artifact-projection SELECT, optionally owner-filtered.

        One statement builder behind both read methods so the projection
        columns, the joins and the scan-state subquery cannot drift between
        the owner-filtered list and the admin's single-record read.
        """
        latest_scan_state = (
            select(ScanJobModel.state)
            .where(ScanJobModel.artifact_id == SoftwareArtifactModel.id)
            .order_by(ScanJobModel.created_at.desc())
            .limit(1)
            .scalar_subquery()
        )
        stmt = (
            select(
                SoftwareArtifactModel,
                SoftwareVersionModel,
                SoftwareModel,
                latest_scan_state,
            )
            .join(
                SoftwareVersionModel,
                SoftwareVersionModel.id == SoftwareArtifactModel.version_id,
            )
            .join(SoftwareModel, SoftwareModel.id == SoftwareVersionModel.software_id)
            .where(SoftwareArtifactModel.status != "DELETED")
            .order_by(SoftwareArtifactModel.created_at.desc())
        )
        if owner_id is not None:
            stmt = stmt.where(SoftwareModel.owner_id == owner_id)
        if software_id is not None:
            stmt = stmt.where(SoftwareModel.id == str(software_id))
        if version_id is not None:
            stmt = stmt.where(SoftwareVersionModel.id == str(version_id))
        if artifact_id is not None:
            stmt = stmt.where(SoftwareArtifactModel.id == str(artifact_id))
        if status:
            stmt = stmt.where(SoftwareArtifactModel.status == status.upper())
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    SoftwareArtifactModel.file_name.ilike(pattern),
                    SoftwareModel.name.ilike(pattern),
                )
            )
        return stmt

    @staticmethod
    def _render_artifact_rows(result) -> list[ArtifactBrowserItem]:
        items = []
        for artifact, version, software, scan_state in result.all():
            items.append(
                ArtifactBrowserItem(
                    artifact_id=UUID(artifact.id),
                    software_id=UUID(software.id),
                    software_name=software.name,
                    version_id=UUID(version.id),
                    version=version.version,
                    filename=artifact.file_name,
                    size_bytes=artifact.size_bytes,
                    sha256=artifact.file_hash,
                    content_type=artifact.content_type,
                    status=artifact.status.lower(),
                    scan_status=scan_state
                    or {
                        "active": "completed",
                        "quarantined": "completed",
                    }.get(artifact.status.lower(), "queued"),
                    quarantine_reason=artifact.quarantine_reason,
                    version_status=version.status,
                    scan_completed_at=artifact.scan_completed_at,
                    created_at=artifact.created_at,
                    updated_at=artifact.updated_at,
                )
            )
        return items


    # ─── Single item operations ───
    async def record_download_event(
        self,
        *,
        software_id: UUID,
        version_id: UUID | None,
        occurred_at: datetime,
    ) -> None:
        """Add one download event to the caller's open transaction.

        The repository only stages and flushes; the surrounding UnitOfWork
        commits or rolls back the event together with the counter increments.
        """
        event = DownloadEventModel(
            id=str(uuid4()),
            software_id=str(software_id),
            version_id=str(version_id) if version_id is not None else None,
            occurred_at=occurred_at,
        )
        try:
            self.session.add(event)
            await self.session.flush()
        except SQLAlchemyError as exc:
            logger.error("Error staging download event: %s", exc, exc_info=False)
            raise RepositoryUnavailableError(
                "Failed to stage download event."
            ) from exc

    async def get(self, software_id: UUID) -> Software | None:
        """Get software by ID with all relationships loaded."""

        try:
            stmt = (
                     select(SoftwareModel)
                     .where(SoftwareModel.id == str(software_id))
                     .options(selectinload(SoftwareModel.versions)
                     .selectinload(SoftwareVersionModel.artifacts))
                    )
            model = await self.session.scalar(stmt)
            if model is None:
                return None
            return software_to_entity(model)

        except SQLAlchemyError as e:
            logger.error(f"Error constructing query for get: {e}", exc_info=False)
            raise RepositoryUnavailableError("Failed to retrieve software") from e

    async def get_for_update(self, artifact_id: UUID) -> Software | None:
        """Load the artifact owner and lock the aggregate rows for a transition."""
        try:
            stmt = (
                select(SoftwareModel)
                .join(SoftwareVersionModel)
                .join(SoftwareArtifactModel)
                .where(SoftwareArtifactModel.id == str(artifact_id))
                .options(
                    selectinload(SoftwareModel.versions).selectinload(
                        SoftwareVersionModel.artifacts
                    )
                )
                .with_for_update()
            )
            model = await self.session.scalar(stmt)
            return software_to_entity(model) if model is not None else None
        except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
                "Failed to lock artifact aggregate."
            ) from exc

    async def save_artifact_transition(
        self, artifact: Artifact, *, expected_status: str
    ) -> None:
        """Update only the lifecycle row and reject stale aggregate writes."""
        stmt = (
            update(SoftwareArtifactModel)
            .where(
                SoftwareArtifactModel.id == str(artifact.id),
                func.lower(SoftwareArtifactModel.status) == expected_status.lower(),
            )
            .values(
                status=artifact.status.value,
                quarantine_reason=artifact.quarantine_reason,
                scan_completed_at=artifact.scan_completed_at,
                # The column is a native UUID (PGUUID); the entity holds a
                # uuid.UUID, and binding a str to it fails the type's bind
                # processor on every backend.
                scan_job_id=artifact.scan_job_id,
                promoted_at=artifact.promoted_at,
                updated_at=artifact.updated_at,
            )
        )
        try:
            result = await self.session.execute(stmt)
        except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
                "Failed to persist artifact transition."
            ) from exc
        if result.rowcount != 1:
            raise RepositoryConflictError(
                "Artifact changed concurrently; lifecycle transition was rejected."
            )

    async def save_version_transition(
        self, version: Version, *, expected_status: str
    ) -> None:
        """Update only the version's status row and reject stale writes.

        The targeted counterpart to ``save_artifact_transition``: publishing a
        version after its last artifact is activated must not drag the rest of
        the aggregate through a whole-object merge, and a concurrent revocation
        has to lose the race loudly rather than be overwritten.
        """
        stmt = (
            update(SoftwareVersionModel)
            .where(
                SoftwareVersionModel.id == str(version.id),
                func.lower(SoftwareVersionModel.status) == expected_status.lower(),
            )
            .values(
                status=version.status.value,
                published_at=version.published_at,
                updated_at=version.updated_at,
            )
        )
        try:
            result = await self.session.execute(stmt)
        except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
                "Failed to persist version transition."
            ) from exc
        if result.rowcount != 1:
            raise RepositoryConflictError(
                "Version changed concurrently; lifecycle transition was rejected."
            )
        
    async def save(self, software: Software) -> Software:
        """
         Stage software for persistence. Caller must commit.
    
         Raises:
           RepositoryUnavailableError: On database failure.
         """
        try:
           model = software_to_model(software)
           merged = await self.session.merge(model)
           await self.session.flush()
           await self.session.refresh(merged)
           return software_to_entity(merged)
        
        except SQLAlchemyError as exc:
           logger.error("Error staging software for save: %s", exc, exc_info=False)
           raise RepositoryUnavailableError(
            "Failed to stage software aggregation."
           ) from exc

    
    async def list_marketplace(
    self,
    *,
    limit: int = 100,
    offset: int = 0
    ) -> list[SoftwareCard]:
        """
         List software cards for marketplace (public only).
         Returns lightweight projection for fast UI rendering.
         Raises:
           RepositoryUnavailableError: On database failure.
         """
        try:
           stmt = (
            select(
                SoftwareModel.id,
                SoftwareModel.name,
                SoftwareModel.description,
                SoftwareModel.price_cents,
                SoftwareModel.currency,
                SoftwareModel.created_at,
                SoftwareVersionModel.version.label("latest_version"),
            )
            # LEFT OUTER, not inner: a package whose first upload is still being
            # processed has no version yet, and an inner join would drop it from the
            # catalogue entirely instead of listing it without a version.
            .outerjoin(
                SoftwareVersionModel,
                SoftwareModel.latest_version_id == SoftwareVersionModel.id,
            )
            .where(SoftwareModel.visibility == SoftwareVisibility.PUBLIC)
            .order_by(
                SoftwareModel.created_at.desc(),
                SoftwareModel.id.desc(),  # stable pagination
            )
            .limit(limit)
            .offset(offset)
            )

           result = await self.session.execute(stmt)

           # Safe, explicit column access (no index-based access)
           rows = result.mappings().all()

           return [
            SoftwareCard(
                id=row["id"],
                name=row["name"],
                description=row["description"],
                price_cents=row["price_cents"],
                currency=row["currency"],
                # The joined ``latest_version`` column was selected but never read
                # back, so the card reported no version even when one existed. A
                # left join makes the null the real case rather than a filtered one.
                latest_version=row["latest_version"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

        except SQLAlchemyError as exc:
           logger.exception("Failed to list marketplace software")
           raise RepositoryUnavailableError(
              "Failed to list marketplace software"
           ) from exc

    async def list_all(self, *, limit: int = 100, offset: int = 0) -> list[Software]:
        """List every package as an aggregate, ordered newest first.

        Eager-loads versions and artifacts because the callers are the moderation
        views, which read version status and per-version download counts. Without
        the ``selectinload`` those would trigger lazy loads on a closed session.
        """
        try:
            stmt = (
                select(SoftwareModel)
                .options(
                    selectinload(SoftwareModel.versions)
                    .selectinload(SoftwareVersionModel.artifacts)
                )
                .where(SoftwareModel.status != SoftwareStatus.DELETED)
                .order_by(SoftwareModel.created_at.desc(), SoftwareModel.id.desc())
                .limit(limit)
                .offset(offset)
            )
            result = await self.session.execute(stmt)
            return [software_to_entity(model) for model in result.scalars().all()]

        except SQLAlchemyError as exc:
            logger.exception("Failed to list all software")
            raise RepositoryUnavailableError("Failed to list all software") from exc

    async def list_owned(self, owner_id: UUID, *, limit: int = 100, offset: int = 0) -> tuple[list[OwnedSoftwareCard], int]:
           try:
               where = SoftwareModel.owner_id == str(owner_id)

               # Count statement
               count_stmt = (
                   select(func.count())
                   .select_from(SoftwareModel)
                   .where(where)
               )
               total = await self.session.scalar(count_stmt) or 0

               # Scalar subquery
               latest_version_sq = (
                                   select(SoftwareVersionModel.version)
                                   .where(SoftwareVersionModel.software_id == SoftwareModel.id)
                                   .order_by(SoftwareVersionModel.created_at.desc())
                                   .limit(1)
                                   .scalar_subquery()
                               )
               # Statement
               stmt = (
                       select(
                           SoftwareModel.id,
                           SoftwareModel.name,
                           SoftwareModel.description,
                           SoftwareModel.visibility,
                           SoftwareModel.status,
                           SoftwareModel.price_cents,
                           SoftwareModel.currency,
                           SoftwareModel.created_at,
                           SoftwareModel.updated_at,
                           latest_version_sq.label("latest_version"),
                       )
                       .where(where)
                       .order_by(
                           SoftwareModel.updated_at.desc(),
                           SoftwareModel.id.desc(),
                       )
                       .offset(offset)
                       .limit(limit)
                   )
               result = await self.session.execute(stmt)
               rows = result.mappings().all()

               return [
                     OwnedSoftwareCard(
                           id=row["id"],
                           name=row["name"],
                           description=row["description"],
                           visibility=row["visibility"],
                           status=row["status"],
                           price_cents=row["price_cents"],
                           currency=row["currency"],
                           created_at=row["created_at"],
                           updated_at=row["updated_at"],
                           latest_version=row["latest_version"],
                       )
                       for row in rows
                   ], total
            
           except SQLAlchemyError as exc:
                logger.exception("Failed to list owned software by: %s, %s", owner_id, exc)
                raise RepositoryUnavailableError(f"Failed to software for owner: {owner_id}")

    async def summary_owned(self, owner_id: UUID) -> tuple[int, int, int, int]:
        try:
            stmt = (
                select(
                    func.count(func.distinct(SoftwareModel.id)),
                    func.count(SoftwareVersionModel.id),
                    func.count(SoftwareVersionModel.id).filter(
                        SoftwareVersionModel.status == VersionStatus.PUBLISHED
                    ),
                    func.coalesce(func.sum(SoftwareVersionModel.download_count), 0),
                )
                .select_from(SoftwareModel)
                .outerjoin(
                    SoftwareVersionModel,
                    SoftwareVersionModel.software_id == SoftwareModel.id,
                )
                .where(
                    SoftwareModel.owner_id == str(owner_id),
                    SoftwareModel.status != SoftwareStatus.DELETED,
                )
            )
            row = (await self.session.execute(stmt)).one()
            return tuple(int(value or 0) for value in row)
        except SQLAlchemyError as exc:
            logger.exception("Failed to summarize software for owner: %s", owner_id)
            raise RepositoryUnavailableError(
                f"Failed to summarize software for owner: {owner_id}"
            ) from exc
      
    async def soft_delete(self, software_id: UUID, deleted_by: UUID | None = None) -> None:
          """
          Stage soft delete. UoW commits/rolls back.
          """
          stmt = (
                 update(SoftwareModel)
                .where(
                      SoftwareModel.id == software_id,
                      SoftwareModel.status != SoftwareStatus.DELETED,
                )
                .values(
                       status=SoftwareStatus.DELETED,
                       deleted_at=datetime.now(timezone.utc),
                        deleted_by=str(deleted_by) if deleted_by is not None else None,
                 )
            )
          try:
            result = await self.session.execute(stmt)
          except SQLAlchemyError as exc:
            raise RepositoryUnavailableError(
               f"Failed to stage soft delete for {software_id}"
              ) from exc
    
          if result.rowcount == 0:
                raise SoftwareNotFoundError(
                f"Software {software_id} not found or already deleted"
             )

    async def search_candidates(
        self,
        query: str | None = None,
        *,
        category_id: UUID | None = None,
        tags: list[str] | None = None,
        limit: int = 500,
    ) -> list[Software]:
        """
        Concrete implementation: fetch unranked candidates.

        Constraints applied here:
        - `visibility` must be PUBLIC
        - `status` must not be DELETED
        - apply category_id and tags filters if provided
        - search query applied using ILIKE on name and description
        - eager load versions and artifacts
        - hard limit of `limit` (max 500 enforced by caller)
        """
        try:
            q = query.strip() if query else None
            stmt = select(SoftwareModel).options(
                selectinload(SoftwareModel.versions).selectinload(SoftwareVersionModel.artifacts)
            ).where(
                SoftwareModel.visibility == SoftwareVisibility.PUBLIC,
                SoftwareModel.status != SoftwareStatus.DELETED,
            )

            if category_id:
                # Compare UUIDs directly; repository accepts UUID or None
                stmt = stmt.where(SoftwareModel.category_id == category_id)

            if tags:
                # tags stored in a text column as comma-separated values (assumption)
                for tag in tags:
                    stmt = stmt.where(func.lower(SoftwareModel.description).ilike(f"%{tag.lower()}%"))

            if q:
                pattern = f"%{q}%"
                stmt = stmt.where(
                    or_(
                        SoftwareModel.name.ilike(pattern),
                        SoftwareModel.description.ilike(pattern),
                    )
                )

            stmt = stmt.order_by(SoftwareModel.created_at.desc()).limit(min(limit, 500))

            result = await self.session.execute(stmt)
            models = result.scalars().all()
            return [software_to_entity(m) for m in models]

        except SQLAlchemyError as exc:
            logger.exception("Failed to search candidates: %s", exc)
            raise RepositoryUnavailableError("Failed to fetch search candidates") from exc



    
