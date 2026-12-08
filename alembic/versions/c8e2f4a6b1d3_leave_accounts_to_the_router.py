"""leave accounts to the router

Revision ID: c8e2f4a6b1d3
Revises: a3d9c1e5f7b2
Create Date: 2026-12-08 14:00:00.000000

"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c8e2f4a6b1d3"
down_revision: Union[str, Sequence[str], None] = "a3d9c1e5f7b2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OLD_TABLES = ["desktop_invites", "desktop_user_access", "devices", "principals", "desktops", "users"]


def upgrade() -> None:
    # Shares now name the router's accounts and machines (xconn-iam): it must have made them.
    if op.get_bind().execute(sa.text("SELECT to_regclass('iam.resources')")).scalar() is None:
        raise RuntimeError("Start the router once first: it creates the iam schema's tables")

    # Accounts start afresh in the router, so nothing here refers to them.
    op.execute("DELETE FROM share.sign_ins")
    op.execute("DELETE FROM share.shares")
    op.drop_constraint("shares_desktop_id_fkey", "shares", schema="share", type_="foreignkey")
    op.drop_constraint("shares_owner_id_fkey", "shares", schema="share", type_="foreignkey")
    op.drop_constraint("sign_ins_user_id_fkey", "sign_ins", schema="share", type_="foreignkey")
    for table in OLD_TABLES:
        op.drop_table(table, schema="deskconn")
    op.execute("DROP TYPE deskconn.invitation_status")
    op.execute("DROP TYPE deskconn.desktop_access_role")

    iam = {"referent_schema": "iam", "source_schema": "share", "ondelete": "CASCADE"}
    op.create_foreign_key("shares_owner_id_fkey", "shares", "accounts", ["owner_id"], ["id"], **iam)
    op.create_foreign_key("shares_desktop_id_fkey", "shares", "resources", ["desktop_id"], ["id"], **iam)
    op.create_foreign_key("sign_ins_user_id_fkey", "sign_ins", "accounts", ["user_id"], ["id"], **iam)


def downgrade() -> None:
    raise NotImplementedError("Accounts moved to the router; restore the database from a backup instead")
