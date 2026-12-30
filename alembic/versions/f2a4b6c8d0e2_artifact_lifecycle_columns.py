"""Add Artifact lifecycle metadata and publication invariant.

Revision ID: f2a4b6c8d0e2
Revises: e1a2b3c4d5e6
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "f2a4b6c8d0e2"
down_revision: Union[str, Sequence[str], None] = "e1a2b3c4d5e6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("sms_artifacts", sa.Column("scan_provider", sa.String(100), nullable=True))
    op.add_column("sms_artifacts", sa.Column("scan_reference", sa.String(255), nullable=True))
    op.add_column(
        "sms_artifacts",
        sa.Column("scan_completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "sms_artifacts",
        sa.Column("scan_job_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "sms_artifacts",
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_sms_artifacts_scan_job_id", "sms_artifacts", ["scan_job_id"], unique=False
    )
    op.execute(
        """
        UPDATE sms_artifacts
        SET promoted_at = COALESCE(scan_completed_at, updated_at)
        WHERE lower(status) = 'active' AND promoted_at IS NULL
        """
    )
    op.create_check_constraint(
        "ck_sms_artifacts_active_requires_promoted",
        "sms_artifacts",
        "lower(status) <> 'active' OR promoted_at IS NOT NULL",
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_sms_artifacts_active_requires_promoted",
        "sms_artifacts",
        type_="check",
    )
    op.drop_index("ix_sms_artifacts_scan_job_id", table_name="sms_artifacts")
    op.drop_column("sms_artifacts", "promoted_at")
    op.drop_column("sms_artifacts", "scan_job_id")
    op.drop_column("sms_artifacts", "scan_completed_at")
    op.drop_column("sms_artifacts", "scan_reference")
    op.drop_column("sms_artifacts", "scan_provider")
