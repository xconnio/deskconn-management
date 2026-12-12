from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, exists, false, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from xconn.exception import ApplicationError

from deskconn import router
from deskconn.share import helpers, models, schemas, uris


async def get_share(db: AsyncSession, share_id: str) -> models.Share | None:
    result = await db.execute(select(models.Share).where(models.Share.id == share_id))
    return result.scalar_one_or_none()


async def lock_share(db: AsyncSession, db_share: models.Share) -> None:
    """Locks the share until the transaction ends and reads it again. A write locks it: the row on
    Postgres, the whole file on SQLite, which has no SELECT ... FOR UPDATE. So only a share the
    caller may change is locked, briefly."""
    await db.execute(update(models.Share).where(models.Share.id == db_share.id).values(id=models.Share.id))
    await db.refresh(db_share)


async def share_exists(db: AsyncSession, share_id: str) -> bool:
    stmt = select(exists().where(models.Share.id == share_id))
    result = await db.execute(stmt)

    return bool(result.scalar())


async def create_share(
    db: AsyncSession, data: schemas.ShareCreate, owner: router.Account, machine: router.Machine
) -> models.Share:
    db_share = models.Share(
        **data.model_dump(exclude={"desktop_authid"}),
        owner_id=owner.id,
        owner_email=owner.email,
        desktop_id=machine.id,
        # As the machine signs in, which the router's lookup may have tidied the caller's up to.
        desktop_authid=machine.authid,
        desktop_realm=machine.realm,
    )
    db.add(db_share)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        # A concurrent create of the same id; any other violation is a bug.
        if await share_exists(db, data.id):
            raise ApplicationError(uris.ERROR_SHARE_EXISTS, f"Share with id '{data.id}' already exists") from None
        raise

    return await get_share(db, db_share.id)


async def lock_owner_shares(db: AsyncSession, owner_id: UUID) -> None:
    """Serializes the owner's share creations until the transaction ends, so concurrent ones
    can't pass the active-share cap."""
    if db.get_bind().dialect.name == "sqlite":
        # Any write takes the file's lock until the transaction ends, even one that changes nothing.
        await db.execute(update(models.Share).where(false()).values(id=models.Share.id))
        return
    await db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(str(owner_id), 0))))


async def count_active_shares(db: AsyncSession, owner_id: UUID, now: datetime) -> int:
    """The owner's shares that are neither revoked, expired nor used up."""
    stmt = select(func.count()).where(
        models.Share.owner_id == owner_id,
        models.Share.revoked_at.is_(None),
        models.Share.not_after > now,
        or_(models.Share.max_downloads.is_(None), models.Share.downloads < models.Share.max_downloads),
    )
    result = await db.execute(stmt)

    return result.scalar_one()


async def purge_shares(db: AsyncSession, owner_id: UUID, before: datetime) -> None:
    """Deletes the owner's shares that ended before `before`, in the caller's transaction."""
    stmt = delete(models.Share).where(
        models.Share.owner_id == owner_id, or_(models.Share.not_after < before, models.Share.revoked_at < before)
    )
    await db.execute(stmt)


async def list_owned_shares(db: AsyncSession, user_id: UUID) -> Sequence[models.Share]:
    stmt = select(models.Share).where(models.Share.owner_id == user_id).order_by(models.Share.created_at.desc())
    result = await db.execute(stmt)

    return result.scalars().all()


async def delete_owned_shares(db: AsyncSession, owner_id: UUID) -> None:
    """Deletes a deleted account's shares, in the caller's transaction."""
    await db.execute(delete(models.Share).where(models.Share.owner_id == owner_id))


async def delete_machine_shares(db: AsyncSession, desktop_id: UUID) -> None:
    """Deletes a deleted machine's shares, in the caller's transaction."""
    await db.execute(delete(models.Share).where(models.Share.desktop_id == desktop_id))


async def forget_recipient(db: AsyncSession, email: str) -> None:
    """Takes a deleted account's email out of shares, revoking those sent only to it, so whoever
    signs up with it later doesn't get them. In the caller's transaction."""
    others = aliased(models.Recipient)
    shared_with_others = (
        select(others.share_id).where(others.share_id == models.Recipient.share_id, others.email != email).exists()
    )
    # Not emptied: a share without recipients is public.
    only_for_it = select(models.Recipient.share_id).where(models.Recipient.email == email, ~shared_with_others)
    await db.execute(
        update(models.Share)
        .where(models.Share.id.in_(only_for_it), models.Share.revoked_at.is_(None))
        .values(revoked_at=helpers.utcnow())
    )
    await db.execute(delete(models.Recipient).where(models.Recipient.email == email, shared_with_others))


def recipient_of(email: str):
    return select(models.Recipient.share_id).where(models.Recipient.email == email)


async def list_received_shares(db: AsyncSession, email: str) -> Sequence[models.Share]:
    """Shares naming this email, not revoked, newest first."""
    stmt = (
        select(models.Share)
        .where(models.Share.id.in_(recipient_of(email)), models.Share.revoked_at.is_(None))
        .order_by(models.Share.created_at.desc())
    )
    result = await db.execute(stmt)

    return result.scalars().all()


async def list_machine_shares(db: AsyncSession, desktop_authid: str, now: datetime) -> Sequence[models.Share]:
    """A machine's shares that are neither revoked nor expired."""
    stmt = select(models.Share).where(
        models.Share.desktop_authid == desktop_authid,
        models.Share.revoked_at.is_(None),
        models.Share.not_after > now,
    )
    result = await db.execute(stmt)

    return result.scalars().all()


async def count_download(db: AsyncSession, db_share: models.Share) -> int:
    """Counts a download of the locked share. Returns its number, never reused."""
    db_share.downloads += 1
    db_share.download_serial += 1
    await db.commit()

    return db_share.download_serial


async def release_download(db: AsyncSession, db_share: models.Share, download: int) -> None:
    """Gives back download of the locked share while it's the latest; moves the number on, so a
    retried release gives back nothing."""
    if download and db_share.download_serial != download:
        return
    if db_share.downloads > 0:
        db_share.downloads -= 1
        db_share.download_serial += 1
        await db.commit()
