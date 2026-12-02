"""add password iterations

Revision ID: c4a1e7d2b9f3
Revises: 5d2e8f1a6b3c
Create Date: 2026-12-01 12:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c4a1e7d2b9f3"
down_revision: Union[str, Sequence[str], None] = "5d2e8f1a6b3c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # The passwords stored so far were derived with 1000 iterations.
    op.add_column(
        "users",
        sa.Column("password_iterations", sa.Integer(), server_default="1000", nullable=False),
        schema="deskconn",
    )


def downgrade() -> None:
    op.drop_column("users", "password_iterations", schema="deskconn")
