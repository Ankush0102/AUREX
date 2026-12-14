
"""add session family id

Revision ID: d555cc0f9c86
Revises: abee7d8448ca
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "d555cc0f9c86"
down_revision: Union[str, Sequence[str], None] = "abee7d8448ca"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Add the column as nullable for existing records.
    op.add_column(
        "user_sessions",
        sa.Column("family_id", sa.UUID(), nullable=True),
    )

    # 2. Give each existing session its own family ID.
    op.execute(
        "UPDATE user_sessions SET family_id = id"
    )

    # 3. Enforce non-nullability.
    op.alter_column(
        "user_sessions",
        "family_id",
        existing_type=sa.UUID(),
        nullable=False,
    )

    # 4. Index family IDs for efficient family-wide revocation.
    op.create_index(
        "ix_user_sessions_family_id",
        "user_sessions",
        ["family_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_user_sessions_family_id",
        table_name="user_sessions",
    )
    op.drop_column("user_sessions", "family_id")
