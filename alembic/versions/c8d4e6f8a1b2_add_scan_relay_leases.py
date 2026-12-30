"""Add scan relay leases, fencing, and transfer metadata.

Revision ID: c8d4e6f8a1b2
Revises: a7c9e1f3b5d7
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "c8d4e6f8a1b2"
down_revision: Union[str, Sequence[str], None] = "a7c9e1f3b5d7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("vendor", sa.String(100), nullable=False, server_default="default"))
    op.add_column("scan_jobs", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scan_jobs", sa.Column("transfer_attempts", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("scan_jobs", sa.Column("lease_owner", sa.String(255), nullable=True))
    op.add_column("scan_jobs", sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scan_jobs", sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scan_jobs", sa.Column("fencing_token", sa.BigInteger(), nullable=False, server_default="0"))
    op.add_column("scan_jobs", sa.Column("relayed_sha256", sa.String(64), nullable=True))
    op.add_column("scan_jobs", sa.Column("relayed_size", sa.BigInteger(), nullable=True))
    op.drop_index("uq_scan_jobs_one_active_artifact", table_name="scan_jobs")
    op.execute(
        sa.text(
            "UPDATE scan_jobs SET state = 'queued', scanner_job_id = NULL, "
            "submitted_at = NULL, last_polled_at = NULL, next_poll_at = NULL "
            "WHERE state IN ('submitted', 'running')"
        )
    )
    op.create_index(
        "uq_scan_jobs_one_active_artifact",
        "scan_jobs",
        ["artifact_id"],
        unique=True,
        postgresql_where=sa.text(
            "state IN ('queued', 'transferring', 'scanning')"
        ),
    )
    op.create_index(
        "ix_scan_jobs_claimable",
        "scan_jobs",
        ["state", "next_attempt_at", "lease_expires_at"],
    )
    op.create_index("ix_scan_jobs_vendor_state", "scan_jobs", ["vendor", "state"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_vendor_state", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_claimable", table_name="scan_jobs")
    op.drop_index("uq_scan_jobs_one_active_artifact", table_name="scan_jobs")
    op.create_index(
        "uq_scan_jobs_one_active_artifact",
        "scan_jobs",
        ["artifact_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('queued', 'submitted', 'running')"),
    )
    for name in (
        "relayed_size",
        "relayed_sha256",
        "fencing_token",
        "heartbeat_at",
        "lease_expires_at",
        "lease_owner",
        "transfer_attempts",
        "next_attempt_at",
        "vendor",
    ):
        op.drop_column("scan_jobs", name)
