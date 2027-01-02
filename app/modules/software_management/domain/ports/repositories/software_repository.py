from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from app.modules.software_management.domain.entities.artifact import Artifact
from app.modules.software_management.domain.entities.software import Software
from app.modules.software_management.domain.entities.version import Version
from app.modules.software_management.domain.value_objects import (
    ArtifactBrowserItem,
    SoftwareCard,
    OwnedSoftwareCard,
)


@runtime_checkable
class ISoftwareRepository(Protocol):
    async def save(self, software: Software) -> None:
        """Persist or update software."""
        ...

    async def record_download_event(
        self,
        *,
        software_id: UUID,
        version_id: UUID | None,
        occurred_at: datetime,
    ) -> None:
        """Stage one timestamped download event in the current transaction."""
        ...

    async def get(self, software_id: UUID) -> Software | None:
        """Get software by ID with all relationships loaded."""
        ...

    async def get_for_update(self, artifact_id: UUID) -> Software | None:
        """Load the artifact's aggregate with a row lock."""
        ...

    async def save_artifact_transition(
        self, artifact: Artifact, *, expected_status: str
    ) -> None:
        """Persist an Artifact transition with compare-and-set semantics."""
        ...

    async def save_version_transition(
        self, version: Version, *, expected_status: str
    ) -> None:
        """Persist a Version status change with compare-and-set semantics.

        The targeted counterpart to ``save_artifact_transition``: the verified
        Safe-verdict workflow activates an artifact and publishes its version
        in one transaction, and the version row gets the same stale-write
        rejection the artifact row has.
        """
        ...

    async def has_purchase(self, *, software_id: UUID, user_id: UUID) -> bool:
        """Check if a buyer has a purchase.

        This one method deliberately does not have a ``...`` body. The
        implementation subclasses this protocol explicitly, so an unimplemented
        member is inherited rather than missing: with a ``...`` body
        ``has_purchase`` returned ``None`` for every user, which is falsy, which
        read as "this user has no purchase" and cost a 403 to anyone who had
        actually bought the software. An unimplemented query that decides
        authorization has to be loud. ``tests/architecture/
        test_ports_have_no_silent_defaults.py`` fails if this returns to ``...``.
        """
        raise NotImplementedError(
            "has_purchase has no data source: the purchase table was removed with the "
            "billing module. See docs/REVIEW.md, Phase 9a, 'Left alone deliberately'."
        )

    async def list_marketplace(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[SoftwareCard]:
        """List software cards for marketplace. Returns (items, total).

        Currently unreachable: no service or route calls it. The public catalogue
        is served by ``search_candidates`` instead, which returns aggregates and
        lets ``SearchAlgorithm`` rank them. Kept because it is a working, tested
        query and the catalogue endpoint is the obvious next thing to build on it
        -- but a caller expecting "the marketplace" should know it wants this
        rather than ``list_all``, which includes non-public rows.
        """
        ...

    async def list_all(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Software]:
        """List every package as a full aggregate, with its versions loaded.

        Distinct from ``list_marketplace``, which returns the flat card projection
        and is filtered to public rows. The admin moderation views need aggregates:
        they read version status and download counts, and neither is on a card.

        Raises rather than defaulting, for the same reason ``has_purchase`` does.
        A ``...`` body returns ``None``, which iterates as zero packages -- so an
        implementation that forgets this override shows an administrator an empty
        platform and reads as "nothing to moderate" instead of as a bug.
        """
        raise NotImplementedError(
            "list_all must be implemented by the adapter: returning the port's body "
            "makes the admin moderation views report an empty platform."
        )

    async def list_owned(
        self,
        owner_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[OwnedSoftwareCard], int]:
        """
        List software owned by owner. Returns (items, total).
         If owner_id is None, returns empty list.
         Used for "My Software" page.
        """
        ...

    async def summary_owned(self, owner_id: UUID) -> tuple[int, int, int, int]:
        """Return package, version, published-version, and download totals for an owner."""
        ...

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
        """Return lifecycle-aware artifact projections owned by the viewer.

        Owner-only by design: every caller is a private workspace or security
        view, and neither may list another owner's artifacts just because the
        package is public. The public catalogue is served by
        ``search_candidates``/``list_marketplace``, and downloads by
        ``get``/``download_url``, none of which pass through here.

        ``limit=None`` removes the row cap; callers that order or page the
        results in application code (the security scan views sort by bucket
        before paginating) need the whole owned set, not a first page of it.
        """
        raise NotImplementedError(
            "list_artifacts must be implemented by the repository adapter."
        )

    async def get_artifact_projection(
        self, *, artifact_id: UUID
    ) -> ArtifactBrowserItem | None:
        """Return one artifact's projection regardless of owner.

        The owner-less counterpart of ``list_artifacts``, for the one read
        that is allowed across owners: an administrator reviewing a single
        scan record. The authorization decision belongs to the caller (the
        security service checks ``is_admin`` before using this); the
        repository supplies the row, not the verdict.
        """
        raise NotImplementedError(
            "get_artifact_projection must be implemented by the repository adapter."
        )

    async def soft_delete(self, software_id: UUID) -> None:
        """Mark as deleted."""
        ...

    async def search_candidates(
        self,
        query: str | None = None,
        *,
        category_id: UUID | None = None,
        tags: list[str] | None = None,
        limit: int = 500,
    ) -> list[Software]:
        """
        Fetch candidate software matching broad filters.
        Returns unranked results — service layer applies ranking.
        """
        ...
