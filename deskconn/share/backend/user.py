from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select, union
from sqlalchemy.ext.asyncio import AsyncSession
from xconn.exception import ApplicationError

from deskconn.share import models, uris


async def account_emails(db: AsyncSession, emails: list[str]) -> list[str]:
    """The emails as recipients are matched: one in another case takes the spelling of the only
    verified account it can be."""
    lowered = {email.lower() for email in emails}
    # Verified accounts only: anyone can sign up as any email, and so claim a recipient's spelling.
    result = await db.execute(
        select(models.User.email).where(func.lower(models.User.email).in_(lowered), models.User.is_verified)
    )
    accounts = result.scalars().all()
    resolved = set()
    for email in emails:
        matches = [account for account in accounts if account.lower() == email.lower()]
        resolved.add(matches[0] if email not in matches and len(matches) == 1 else email)
    return sorted(resolved)


async def get_user_by_email(db: AsyncSession, email: str) -> models.User | None:
    stmt = select(models.User).where(models.User.email == email)
    result = await db.execute(stmt)

    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: UUID) -> models.User | None:
    stmt = select(models.User).where(models.User.id == user_id)
    result = await db.execute(stmt)

    return result.scalar_one_or_none()


async def get_verified_user(db: AsyncSession, authid: str | None) -> models.User:
    """The calling user, who must exist and be verified."""
    db_user = await get_user_by_email(db, authid) if authid else None
    if db_user is None:
        raise ApplicationError(uris.ERROR_USER_NOT_FOUND, f"User with authid '{authid}' not found")

    if not db_user.is_verified:
        raise ApplicationError(uris.ERROR_USER_NOT_VERIFIED, f"User with authid '{authid}' is not verified")

    return db_user


async def get_user_public_keys(db: AsyncSession, email: str, now: datetime) -> list[str]:
    """The CryptoSign keys a user can log in with: unexpired principals and devices."""
    user_id = select(models.User.id).where(models.User.email == email).scalar_subquery()
    stmt = union(
        select(models.Principal.public_key).where(
            models.Principal.user_id == user_id, models.Principal.expires_at > now
        ),
        select(models.Device.public_key).where(models.Device.user_id == user_id),
    )
    result = await db.execute(stmt)

    return sorted(result.scalars().all())
