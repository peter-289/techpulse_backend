"""Add download events for per-day analytics.

Revision ID: b3d5f7a9c1e2
Revises: 6e40cf783034
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b3d5f7a9c1e2"
down_revision: Union[str, Sequence[str], None] = "6e40cf783034"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "download_events",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("software_id", sa.String(36), nullable=False),
        sa.Column("version_id", sa.String(36), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["software_id"], ["sms_softwares.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["version_id"], ["sms_versions.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_download_events_software_occurred",
        "download_events",
        ["software_id", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_download_events_software_occurred",
        table_name="download_events",
    )
    op.drop_table("download_events")
