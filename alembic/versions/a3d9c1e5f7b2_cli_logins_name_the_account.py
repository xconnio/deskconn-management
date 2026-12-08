"""cli logins name the router's account

Revision ID: a3d9c1e5f7b2
Revises: a6d3f0c8e215
Create Date: 2026-12-08 13:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a3d9c1e5f7b2"
down_revision: Union[str, Sequence[str], None] = "a6d3f0c8e215"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Logins last minutes: those in flight are dropped rather than carried over.
    op.execute("DELETE FROM deskconn.cli_logins")
    op.drop_index(op.f("ix_deskconn_cli_logins_user_id"), table_name="cli_logins", schema="deskconn")
    op.drop_column("cli_logins", "user_id", schema="deskconn")
    op.add_column("cli_logins", sa.Column("email", sa.Text(), nullable=True), schema="deskconn")


def downgrade() -> None:
    op.execute("DELETE FROM deskconn.cli_logins")
    op.drop_column("cli_logins", "email", schema="deskconn")
    op.add_column("cli_logins", sa.Column("user_id", sa.UUID(), nullable=True), schema="deskconn")
    op.create_foreign_key(
        None,
        "cli_logins",
        "users",
        ["user_id"],
        ["id"],
        source_schema="deskconn",
        referent_schema="deskconn",
        ondelete="CASCADE",
    )
    op.create_index(op.f("ix_deskconn_cli_logins_user_id"), "cli_logins", ["user_id"], unique=False, schema="deskconn")
