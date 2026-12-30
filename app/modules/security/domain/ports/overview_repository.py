from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class SecurityOverviewRepository(Protocol):
    """The platform-wide admin overview, as one repository call.

    The overview counts rows across contexts (users, software, alerts, audit
    trail, scan reports); that counting is persistence work and belongs in a
    repository, not in an application service reaching for ORM models. The
    return is the read-model dict the admin endpoint renders — a projection,
    not a domain object, and deliberately typed as one.
    """

    async def overview(self, *, days: int) -> dict: ...
