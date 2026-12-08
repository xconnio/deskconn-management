"""mark the share site's principals

Revision ID: a6d3f0c8e215
Revises: 7c3f1b9e2d4a
Create Date: 2026-12-08 12:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "a6d3f0c8e215"
down_revision: Union[str, Sequence[str], None] = "7c3f1b9e2d4a"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Existing share site keys can't be told apart: they stay full keys until they expire (a month).
    op.add_column(
        "principals",
        sa.Column("share", sa.Boolean(), server_default=sa.false(), nullable=False),
        schema="deskconn",
    )


def downgrade() -> None:
    op.drop_column("principals", "share", schema="deskconn")
