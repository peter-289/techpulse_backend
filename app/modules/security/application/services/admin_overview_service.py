from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.infrastructure.database.models.audit_event import AuditEvent
from app.infrastructure.database.models.security_alert import SecurityAlert
from app.infrastructure.database.models.security_scan_report import SecurityScanReportModel
from app.infrastructure.database.models.software import (
    SoftwareArtifactModel,
    SoftwareModel,
    SoftwareVersionModel,
)
from app.infrastructure.database.models.user import User
from app.modules.shared.enums import RoleEnum, UserStatus, VersionStatus


async def _count(session: AsyncSession, model, *criteria) -> int:
    value = await session.scalar(select(func.count()).select_from(model).where(*criteria))
    return int(value or 0)


async def build_admin_overview(session: AsyncSession, *, days: int = 30) -> dict:
    days = max(1, min(days, 365))
    since = datetime.now(timezone.utc) - timedelta(days=days)
    scan_total = await _count(session, SecurityScanReportModel)
    scans_clean = await _count(session, SecurityScanReportModel, SecurityScanReportModel.verdict == 'clean')
    scans_failed = await _count(session, SecurityScanReportModel, SecurityScanReportModel.status.in_(['failed', 'error']))
    users_total = await _count(session, User)
    users_active = await _count(session, User, User.status == UserStatus.VERIFIED)
    software_packages = await _count(session, SoftwareModel)
    software_versions = await _count(session, SoftwareVersionModel)
    published_versions = await _count(session, SoftwareVersionModel, SoftwareVersionModel.status == VersionStatus.PUBLISHED)
    total_downloads = int(await session.scalar(select(func.coalesce(func.sum(SoftwareModel.download_count), 0))) or 0)
    return {
        'range_days': days,
        'users': {
            'total': users_total,
            'active': users_active,
            'suspended': await _count(session, User, User.status == UserStatus.SUSPENDED),
            'admins': await _count(session, User, User.role == RoleEnum.ADMIN),
            'new': await _count(session, User, User.created_at >= since),
        },
        'software_packages': software_packages,
        'software_versions': software_versions,
        'published_versions': published_versions,
        'artifacts': await _count(session, SoftwareArtifactModel),
        'downloads': total_downloads,
        'scans': {'total': scan_total, 'successful': scans_clean, 'failed': scans_failed},
        'security_alerts': {
            'total': await _count(session, SecurityAlert),
            'unacknowledged': await _count(session, SecurityAlert, SecurityAlert.acknowledged.is_(False)),
        },
        'recent_activity': await _count(session, AuditEvent, AuditEvent.occurred_at >= since),
        # Flat aliases keep the existing admin page contract stable while the
        # nested groups provide a clearer contract for new admin consumers.
        'total_users': users_total,
        'verified_users': users_active,
        'total_packages': software_packages,
        'total_versions': software_versions,
        'total_downloads': total_downloads,
    }
