from uuid import UUID

from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from deskconn import iam
from deskconn.share import helpers


async def get_desktop_by_authid(db: AsyncSession, authid: str) -> iam.Resource | None:
    stmt = select(iam.Resource).where(iam.Resource.authid == authid)
    result = await db.execute(stmt)

    return result.scalar_one_or_none()


async def is_desktop_owner_or_admin(db: AsyncSession, desktop_id: UUID, user_id: UUID) -> bool:
    """Whether the user is the machine's owner or an admin: only they may share its files."""
    stmt = select(
        exists().where(
            iam.Access.resource_id == desktop_id,
            iam.Access.account_id == user_id,
            iam.Access.role.in_(helpers.SHARING_ROLES),
        )
    )
    result = await db.execute(stmt)

    return bool(result.scalar())
