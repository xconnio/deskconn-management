"""add share sign-ins

Revision ID: 7c3f1b9e2d4a
Revises: e20d2ee049c3
Create Date: 2026-12-04 12:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "7c3f1b9e2d4a"
down_revision: Union[str, Sequence[str], None] = "e20d2ee049c3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # deskconn-share's: the share site signing in through the web app.
    op.create_table(
        "sign_ins",
        sa.Column("code_hash", sa.Text(), nullable=False),
        sa.Column("challenge", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["deskconn.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("code_hash"),
        schema="share",
    )
    op.create_index(op.f("ix_share_sign_ins_expires_at"), "sign_ins", ["expires_at"], unique=False, schema="share")


def downgrade() -> None:
    op.drop_index(op.f("ix_share_sign_ins_expires_at"), table_name="sign_ins", schema="share")
    op.drop_table("sign_ins", schema="share")
