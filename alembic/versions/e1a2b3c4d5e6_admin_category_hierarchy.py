"""Add category hierarchy support for the admin console."""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = 'e1a2b3c4d5e6'
down_revision: Union[str, Sequence[str], None] = 'd7e8f9a0b1c2'
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.add_column('categories', sa.Column('parent_id', sa.UUID(), nullable=True))
    op.create_foreign_key('fk_categories_parent_id', 'categories', 'categories', ['parent_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_categories_parent_id', 'categories', ['parent_id'])

def downgrade() -> None:
    op.drop_index('ix_categories_parent_id', table_name='categories')
    op.drop_constraint('fk_categories_parent_id', 'categories', type_='foreignkey')
    op.drop_column('categories', 'parent_id')
