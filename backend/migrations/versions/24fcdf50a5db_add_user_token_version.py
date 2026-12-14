"""add user token version

Revision ID: 24fcdf50a5db
Revises: d555cc0f9c86
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "24fcdf50a5db"
down_revision: Union[str, Sequence[str], None] = "d555cc0f9c86"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column(
            "token_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade() -> None:
    op.drop_column("users", "token_version")