from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable
from uuid import UUID

from app.modules.scanning.domain.scan_job import ScanJob


@runtime_checkable
class IScanJobRepository(Protocol):
    """The durable scan-job store, as the scanning application layer needs it.

    The port lists what the *application* layer consumes: intake adds, the
    orchestrator saves (fenced, while it holds a lease) and heartbeats. The
    claim/recover/due surface belongs to the worker pools, which are adapters
    and may use the concrete repository directly; keeping it off the port stops
    the port from mirroring the whole adapter.
    """

    async def add(self, job: ScanJob) -> None: ...

    async def save(self, job: ScanJob) -> None: ...

    async def save_fenced(
        self,
        job: ScanJob,
        *,
        owner: str,
        fencing_token: int,
        now: datetime | None = None,
    ) -> bool: ...

    async def heartbeat(
        self,
        *,
        job_id: UUID,
        owner: str,
        fencing_token: int,
        now: datetime,
        lease_seconds: int = 60,
    ) -> bool: ...
