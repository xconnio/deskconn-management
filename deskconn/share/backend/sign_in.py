from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from deskconn.share import models


async def purge_sign_ins(db: AsyncSession, before: datetime) -> None:
    """Deletes sign-in codes that expired before `before`, in the caller's transaction."""
    stmt = delete(models.SignIn).where(models.SignIn.expires_at <= before)
    await db.execute(stmt)


async def create_sign_in(db: AsyncSession, code_hash: str, challenge: str, email: str, expires_at: datetime) -> None:
    db_sign_in = models.SignIn(code_hash=code_hash, challenge=challenge, email=email, expires_at=expires_at)
    db.add(db_sign_in)
    await db.commit()


async def take_sign_in(db: AsyncSession, code_hash: str) -> models.SignIn | None:
    """Deletes the sign-in code and returns it, expired or not: used once, even by two redeems at a time."""
    stmt = delete(models.SignIn).where(models.SignIn.code_hash == code_hash).returning(models.SignIn)
    result = await db.execute(stmt)

    db_sign_in = result.scalar_one_or_none()
    await db.commit()
    return db_sign_in


async def forget_account(db: AsyncSession, email: str) -> None:
    """Deletes a deleted account's sign-in codes, in the caller's transaction."""
    await db.execute(delete(models.SignIn).where(models.SignIn.email == email))
