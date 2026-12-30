"""Add scanner job orchestration state.

Revision ID: a7c9e1f3b5d7
Revises: f2a4b6c8d0e2
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a7c9e1f3b5d7"
down_revision: Union[str, Sequence[str], None] = "f2a4b6c8d0e2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("artifact_id", sa.String(36), nullable=False),
        sa.Column("version_id", sa.String(36), nullable=False),
        sa.Column("software_id", sa.String(36), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("idempotency_key", sa.String(255), nullable=False),
        sa.Column("state", sa.String(20), nullable=False),
        sa.Column("scanner_job_id", sa.String(255), nullable=True),
        sa.Column("object_key", sa.String(512), nullable=False),
        sa.Column("expected_sha256", sa.String(64), nullable=False),
        sa.Column("expected_size", sa.Integer(), nullable=False),
        sa.Column("expected_etag", sa.String(255), nullable=True),
        sa.Column("platform", sa.String(64), nullable=False),
        sa.Column("declared_filename", sa.String(255), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_polled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_poll_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verdict", sa.String(20), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("report_ref", sa.String(512), nullable=True),
        sa.Column("report_sha256", sa.String(64), nullable=True),
        sa.Column("scanner_version", sa.String(100), nullable=True),
        sa.Column("rules_version", sa.String(100), nullable=True),
        sa.Column("model_version", sa.String(100), nullable=True),
        sa.Column("error_code", sa.String(100), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("idempotency_key"),
    )
    op.create_index("ix_scan_jobs_artifact_id", "scan_jobs", ["artifact_id"])
    op.create_index(
        "ix_scan_jobs_state_next_poll", "scan_jobs", ["state", "next_poll_at"]
    )
    op.create_index(
        "uq_scan_jobs_one_active_artifact",
        "scan_jobs",
        ["artifact_id"],
        unique=True,
        postgresql_where=sa.text("state IN ('queued', 'submitted', 'running')"),
    )


def downgrade() -> None:
    op.drop_index("uq_scan_jobs_one_active_artifact", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_state_next_poll", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_artifact_id", table_name="scan_jobs")
    op.drop_table("scan_jobs")
