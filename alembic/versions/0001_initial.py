"""DeskConn's own tables, next to the router's accounts

Revision ID: 0001
Revises:
Create Date: 2026-12-09 12:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from deskconn.database.types import Id, UtcDateTime

revision: str = "0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def schemas() -> tuple[str | None, str | None, str | None]:
    """deskconn, share and the router's iam: none on SQLite, where all share the file."""
    if op.get_bind().dialect.name == "sqlite":
        return None, None, None
    return "deskconn", "share", "iam"


def upgrade() -> None:
    deskconn, share, iam = schemas()
    # The shares refer to the router's tables, which it creates when it first starts.
    if not sa.inspect(op.get_bind()).has_table("resources", schema=iam):
        raise RuntimeError("Start the router once first, with iam.store set to this database")
    accounts = f"{iam}.accounts.id" if iam else "accounts.id"
    resources = f"{iam}.resources.id" if iam else "resources.id"
    if share:
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {share}")

    op.create_table(
        "cli_logins",
        sa.Column("id", Id(), primary_key=True),
        sa.Column("device_code_hash", sa.Text(), nullable=False, unique=True),
        sa.Column("user_code", sa.Text(), nullable=False, unique=True),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False, server_default="login"),
        sa.Column(
            "status",
            sa.Enum("pending", "approved", "denied", name="cli_login_status", native_enum=False),
            nullable=False,
        ),
        sa.Column("expires_at", UtcDateTime(), nullable=False),
        sa.Column("created_at", UtcDateTime()),
        sa.Column("session_id", sa.BigInteger(), nullable=False),
        sa.Column("email", sa.Text()),
        schema=deskconn,
    )

    op.create_table(
        "shares",
        sa.Column("id", sa.Text(), primary_key=True),
        sa.Column(
            "content_type",
            sa.Enum("file", "folder", "secret", name="content_type", native_enum=False),
            nullable=False,
        ),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("size", sa.BigInteger()),
        sa.Column("auth_token_hash", sa.Text()),
        sa.Column("not_before", UtcDateTime()),
        sa.Column("not_after", UtcDateTime(), nullable=False),
        sa.Column("max_downloads", sa.Integer()),
        sa.Column("downloads", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("download_serial", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("revoked_at", UtcDateTime()),
        sa.Column("created_at", UtcDateTime(), nullable=False),
        sa.Column("owner_id", Id(), sa.ForeignKey(accounts, ondelete="CASCADE"), nullable=False),
        sa.Column("desktop_id", Id(), sa.ForeignKey(resources, ondelete="CASCADE"), nullable=False),
        schema=share,
    )
    op.create_index("ix_share_shares_owner_id", "shares", ["owner_id"], schema=share)
    op.create_index("ix_share_shares_desktop_id", "shares", ["desktop_id"], schema=share)

    share_id = f"{share}.shares.id" if share else "shares.id"
    op.create_table(
        "share_recipients",
        sa.Column("share_id", sa.Text(), sa.ForeignKey(share_id, ondelete="CASCADE"), primary_key=True),
        sa.Column("email", sa.Text(), primary_key=True),
        schema=share,
    )
    op.create_index("ix_share_share_recipients_email", "share_recipients", ["email"], schema=share)

    op.create_table(
        "sign_ins",
        sa.Column("code_hash", sa.Text(), primary_key=True),
        sa.Column("challenge", sa.Text(), nullable=False),
        sa.Column("expires_at", UtcDateTime(), nullable=False),
        sa.Column("user_id", Id(), sa.ForeignKey(accounts, ondelete="CASCADE"), nullable=False),
        schema=share,
    )
    op.create_index("ix_share_sign_ins_expires_at", "sign_ins", ["expires_at"], schema=share)


def downgrade() -> None:
    deskconn, share, _ = schemas()
    op.drop_table("sign_ins", schema=share)
    op.drop_table("share_recipients", schema=share)
    op.drop_table("shares", schema=share)
    op.drop_table("cli_logins", schema=deskconn)
