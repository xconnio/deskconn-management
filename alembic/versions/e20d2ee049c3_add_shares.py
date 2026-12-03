"""add shares

Revision ID: e20d2ee049c3
Revises: c4a1e7d2b9f3
Create Date: 2026-12-01 14:19:43.131448

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "e20d2ee049c3"
down_revision: Union[str, Sequence[str], None] = "c4a1e7d2b9f3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # deskconn-share's table: in a schema of its own, apart from the account's.
    op.execute("CREATE SCHEMA IF NOT EXISTS share")
    op.create_table(
        "shares",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column(
            "content_type", sa.Enum("file", "folder", "secret", name="content_type", schema="share"), nullable=False
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=True),
        sa.Column("auth_token_hash", sa.Text(), nullable=True),
        sa.Column("recipients", postgresql.ARRAY(sa.Text()), server_default="{}", nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column("max_downloads", sa.Integer(), nullable=True),
        sa.Column("downloads", sa.Integer(), server_default="0", nullable=False),
        sa.Column("download_serial", sa.Integer(), server_default="0", nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("owner_id", sa.UUID(), nullable=False),
        sa.Column("desktop_id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(["desktop_id"], ["deskconn.desktops.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["owner_id"], ["deskconn.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        schema="share",
    )
    op.create_index(op.f("ix_share_shares_desktop_id"), "shares", ["desktop_id"], unique=False, schema="share")
    op.create_index(op.f("ix_share_shares_owner_id"), "shares", ["owner_id"], unique=False, schema="share")
    op.create_index(
        "ix_shares_recipients", "shares", ["recipients"], unique=False, schema="share", postgresql_using="gin"
    )


def downgrade() -> None:
    op.drop_index("ix_shares_recipients", table_name="shares", schema="share", postgresql_using="gin")
    op.drop_index(op.f("ix_share_shares_owner_id"), table_name="shares", schema="share")
    op.drop_index(op.f("ix_share_shares_desktop_id"), table_name="shares", schema="share")
    op.drop_table("shares", schema="share")
    sa.Enum(name="content_type", schema="share").drop(op.get_bind(), checkfirst=True)
    op.execute("DROP SCHEMA IF EXISTS share")
