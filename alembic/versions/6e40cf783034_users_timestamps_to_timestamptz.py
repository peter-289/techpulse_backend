"""Convert users timestamp columns to timestamptz.

The initial revision created ``users.created_at``, ``users.updated_at``,
``users.verification_email_last_sent_at`` and
``users.verification_email_next_retry_at`` as ``TIMESTAMP`` (without time zone),
while the ORM model declares them ``DateTime(timezone=True)``. Every value the
application writes is an aware-UTC datetime (``datetime.now(timezone.utc)``) and
the server default is ``now()``, and the database session runs in ``Etc/UTC``, so
the stored naive values are UTC wall-clock instants. This migration reinterprets
them as UTC (``AT TIME ZONE 'UTC'``) and promotes the columns to
``TIMESTAMP WITH TIME ZONE`` so the schema matches the model. Nullability and the
``now()`` defaults on ``created_at`` / ``updated_at`` are preserved.

Revision ID: 6e40cf783034
Revises: c8d4e6f8a1b2
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "6e40cf783034"
down_revision: Union[str, Sequence[str], None] = "c8d4e6f8a1b2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # created_at / updated_at: NOT NULL with a now() default. The type change
    # rebuilds ix_users_verification_retry_lookup automatically (it references
    # created_at); the default is re-asserted so it survives the rewrite.
    op.alter_column(
        "users",
        "created_at",
        existing_type=sa.TIMESTAMP(),
        type_=sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("now()"),
        postgresql_using="created_at AT TIME ZONE 'UTC'",
    )
    op.alter_column(
        "users",
        "updated_at",
        existing_type=sa.TIMESTAMP(),
        type_=sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("now()"),
        postgresql_using="updated_at AT TIME ZONE 'UTC'",
    )
    # verification-email bookkeeping: nullable, no default.
    op.alter_column(
        "users",
        "verification_email_last_sent_at",
        existing_type=sa.TIMESTAMP(),
        type_=sa.DateTime(timezone=True),
        nullable=True,
        postgresql_using="verification_email_last_sent_at AT TIME ZONE 'UTC'",
    )
    op.alter_column(
        "users",
        "verification_email_next_retry_at",
        existing_type=sa.TIMESTAMP(),
        type_=sa.DateTime(timezone=True),
        nullable=True,
        postgresql_using="verification_email_next_retry_at AT TIME ZONE 'UTC'",
    )


def downgrade() -> None:
    # Reverse the conversion: read each timestamptz as a UTC instant and store
    # the UTC wall-clock time back into a naive timestamp.
    op.alter_column(
        "users",
        "verification_email_next_retry_at",
        existing_type=sa.DateTime(timezone=True),
        type_=sa.TIMESTAMP(),
        nullable=True,
        postgresql_using="verification_email_next_retry_at AT TIME ZONE 'UTC'",
    )
    op.alter_column(
        "users",
        "verification_email_last_sent_at",
        existing_type=sa.DateTime(timezone=True),
        type_=sa.TIMESTAMP(),
        nullable=True,
        postgresql_using="verification_email_last_sent_at AT TIME ZONE 'UTC'",
    )
    op.alter_column(
        "users",
        "updated_at",
        existing_type=sa.DateTime(timezone=True),
        type_=sa.TIMESTAMP(),
        nullable=False,
        server_default=sa.text("now()"),
        postgresql_using="updated_at AT TIME ZONE 'UTC'",
    )
    op.alter_column(
        "users",
        "created_at",
        existing_type=sa.DateTime(timezone=True),
        type_=sa.TIMESTAMP(),
        nullable=False,
        server_default=sa.text("now()"),
        postgresql_using="created_at AT TIME ZONE 'UTC'",
    )