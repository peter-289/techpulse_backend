"""Authenticated security views backed by the durable scan-job flow."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from app.modules.security.dependencies import (
    CurrentUser,
    get_current_user,
    get_security_scan_query_service,
)
from app.modules.security.application.services.scan_query_service import (
    SecurityScanQueryService,
)

router = APIRouter(prefix="/api/v1/security", tags=["Security"])


class ScanRequest(BaseModel):
    artifact_id: UUID


@router.get("/scans")
async def list_scans(
    limit: int = Query(50, ge=1, le=200),
    software_id: UUID | None = Query(None),
    version_id: UUID | None = Query(None),
    artifact_id: UUID | None = Query(None),
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> list[dict]:
    return await service.list_scans(
        viewer_id=current_user.user_id,
        limit=limit,
        software_id=software_id,
        version_id=version_id,
        artifact_id=artifact_id,
    )


@router.get("/scan-reports")
async def list_scan_reports(
    limit: int = Query(50, ge=1, le=200),
    software_id: UUID | None = Query(None),
    version_id: UUID | None = Query(None),
    artifact_id: UUID | None = Query(None),
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> list[dict]:
    return await service.list_scans(
        viewer_id=current_user.user_id,
        limit=limit,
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
    report = await service.get_scan(scan_id=scan_id, viewer_id=current_user.user_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scan report not found"
        )
    return report


@router.post("/scan", status_code=status.HTTP_202_ACCEPTED)
async def rescan_artifact(
    payload: ScanRequest,
    _current_user: CurrentUser = Depends(get_current_user),
) -> dict:
    # Rescans require a dedicated application command so the artifact lifecycle
    # can reset the current artifact and create a new idempotent scan attempt.
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="Artifact rescans are not enabled in the relay flow.",
    )


@router.get("/summary")
async def security_summary(
    limit: int = Query(200, ge=1, le=1000),
    service: SecurityScanQueryService = Depends(get_security_scan_query_service),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, int | object | None]:
    return await service.summary(viewer_id=current_user.user_id, limit=limit)
