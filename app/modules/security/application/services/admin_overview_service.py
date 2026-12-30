"""The platform admin overview use case.

The counting itself is persistence work across contexts — users, software,
alerts, the audit trail, the legacy scan-report table — and lives in
``SecurityOverviewRepository``. What remains here is the use-case seam: the
router asks for "the overview for the last N days", and the service hands it to
the repository behind its port. The service touches no ORM model and no
session (R4/R5/R8); the window clamp is the repository's, because the window is
part of the query it issues.
"""

from __future__ import annotations

from app.modules.security.domain.ports.overview_repository import (
    SecurityOverviewRepository,
)


class AdminOverviewService:
    def __init__(self, *, overview_repository: SecurityOverviewRepository) -> None:
        self._overview = overview_repository

    async def build(self, *, days: int = 30) -> dict:
        return await self._overview.overview(days=days)
