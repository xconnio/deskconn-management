from datetime import datetime
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from xconn.exception import ApplicationError

from deskconn import iam
from deskconn.share import uris


async def get_user_by_email(db: AsyncSession, email: str) -> iam.Account | None:
    stmt = select(iam.Account).where(iam.Account.email == email)
    result = await db.execute(stmt)

    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: UUID) -> iam.Account | None:
    stmt = select(iam.Account).where(iam.Account.id == user_id)
    result = await db.execute(stmt)

    return result.scalar_one_or_none()


async def get_verified_user(db: AsyncSession, authid: str | None) -> iam.Account:
    """The calling user, who must exist and be verified."""
    db_user = await get_user_by_email(db, authid) if authid else None
    if db_user is None:
        raise ApplicationError(uris.ERROR_USER_NOT_FOUND, f"User with authid '{authid}' not found")

    if not db_user.is_verified:
        raise ApplicationError(uris.ERROR_USER_NOT_VERIFIED, f"User with authid '{authid}' is not verified")

    return db_user


async def get_user_public_keys(db: AsyncSession, account_id: UUID, now: datetime) -> list[str]:
    """The keys an account can log in with: unexpired ones and devices'."""
    stmt = select(iam.Principal.public_key).where(
        iam.Principal.account_id == account_id,
        or_(iam.Principal.expires_at.is_(None), iam.Principal.expires_at > now),
    )
    result = await db.execute(stmt)

    return sorted(result.scalars().all())
