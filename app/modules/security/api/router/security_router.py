"""Authenticated security views backed by the durable scan-job flow."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from app.modules.security.dependencies import (
    CurrentUser,
    get_current_user,
    get_security_scan_query_service,
)
from app.modules.security.application.services.scan_display import BUCKET_ORDER
from app.modules.security.application.services.scan_query_service import (
    SecurityScanQueryService,
)

router = APIRouter(prefix="/api/v1/security", tags=["Security"])

#: The buckets the list may be filtered by. A literal rather than a free
#: string so an unknown bucket is a 422 at the edge instead of an empty list
#: that reads as "nothing needs your attention".
SecurityBucket = Literal["needs_action", "in_progress", "passed"]

assert set(BUCKET_ORDER) == set(SecurityBucket.__args__), (
    "the bucket filter and the service's bucket order disagree"
)


class ScanRequest(BaseModel):
    artifact_id: UUID


@router.get("/scans")
async def list_scans(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    bucket: SecurityBucket | None = Query(None),
    software_id: UUID | None = Query(None),
    version_id: UUID | None = Query(None),
    artifact_id: UUID | None = Query(None),
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    """The signed-in user's own scan records, worst bucket first."""
    return await service.list_scans(
        viewer_id=current_user.user_id,
        limit=limit,
        offset=offset,
        bucket=bucket,
        software_id=software_id,
        version_id=version_id,
        artifact_id=artifact_id,
    )


@router.get("/scan-reports")
async def list_scan_reports(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    bucket: SecurityBucket | None = Query(None),
    software_id: UUID | None = Query(None),
    version_id: UUID | None = Query(None),
    artifact_id: UUID | None = Query(None),
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    """Alias of ``/scans``; the two have always returned the same records."""
    return await service.list_scans(
        viewer_id=current_user.user_id,
        limit=limit,
        offset=offset,
        bucket=bucket,
        software_id=software_id,
        version_id=version_id,
        artifact_id=artifact_id,
    )


@router.get("/scan-reports/{scan_id}")
async def get_scan_report(
    scan_id: UUID,
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    # Owner or admin; anyone else gets a 404 rather than a 403, so the
    # endpoint does not confirm that another user's record exists.
    report = await service.get_scan(
        scan_id=scan_id,
        viewer_id=current_user.user_id,
        is_admin=current_user.is_admin,
    )
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan report not found"
        )
    return report


@router.post("/scan", status_code=status.HTTP_501_NOT_IMPLEMENTED)
async def rescan_artifact(
    payload: ScanRequest,
    _current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    # Rescans require a dedicated application command so the artifact lifecycle
    # can reset the current artifact and create a new idempotent scan attempt.
    # Declared as 501, not 202: the request is accepted by no worker, and a
    # client told "accepted" would wait forever for a result that never comes.
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Artifact rescans are not enabled in the relay flow.",
    )


@router.get("/summary")
async def security_summary(
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    """Bucket counts over every artifact the signed-in user owns."""
    return await service.summary(viewer_id=current_user.user_id)