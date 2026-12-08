from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, exists, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload
from xconn.exception import ApplicationError

from deskconn import iam
from deskconn.share import helpers, models, schemas, uris


def select_shares():
    """Shares with owner and desktop loaded, and whether the owner may still share from it."""
    owner_can_share = exists().where(
        iam.Access.resource_id == models.Share.desktop_id,
        iam.Access.account_id == models.Share.owner_id,
        iam.Access.role.in_(helpers.SHARING_ROLES),
    )
    return select(models.Share, owner_can_share).options(
        joinedload(models.Share.owner, innerjoin=True), joinedload(models.Share.desktop, innerjoin=True)
    )


def with_owner_can_share(rows) -> list[models.Share]:
    shares = []
    for db_share, owner_can_share in rows:
        db_share.owner_can_share = owner_can_share
        shares.append(db_share)

    return shares


async def get_share(db: AsyncSession, share_id: str, for_update: bool = False) -> models.Share | None:
    stmt = select_shares().where(models.Share.id == share_id)
    if for_update:
        stmt = stmt.with_for_update(of=models.Share)
    result = await db.execute(stmt)

    row = result.one_or_none()
    if row is None:
        return None

    db_share, owner_can_share = row
    db_share.owner_can_share = owner_can_share
    return db_share


async def get_machine_share(db: AsyncSession, share_id: str, machine_authid: str) -> models.Share:
    """The share, locked, when it is served by this machine."""
    db_share = await get_share(db, share_id, for_update=True)
    if db_share is None or db_share.desktop.authid != machine_authid:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")

    return db_share


async def share_exists(db: AsyncSession, share_id: str) -> bool:
    stmt = select(exists().where(models.Share.id == share_id))
    result = await db.execute(stmt)

    return bool(result.scalar())


async def create_share(
    db: AsyncSession, data: schemas.ShareCreate, user: iam.Account, desktop: iam.Resource
) -> models.Share:
    db_share = models.Share(**data.model_dump(exclude={"desktop_authid"}), owner_id=user.id, desktop_id=desktop.id)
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
    stmt = select(func.pg_advisory_xact_lock(func.hashtextextended(str(owner_id), 0)))
    await db.execute(stmt)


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


async def list_owned_shares(db: AsyncSession, user_id: UUID) -> list[models.Share]:
    stmt = select_shares().where(models.Share.owner_id == user_id).order_by(models.Share.created_at.desc())
    result = await db.execute(stmt)

    return with_owner_can_share(result.all())


async def forget_recipient(db: AsyncSession, email: str) -> None:
    """Takes a deleted account's email out of shares, revoking those sent only to it, so whoever
    signs up with it later doesn't get them."""
    await db.execute(
        update(models.Share)
        .where(models.Share.recipients == [email], models.Share.revoked_at.is_(None))
        .values(revoked_at=func.now())
    )
    await db.execute(
        update(models.Share)
        .where(models.Share.recipients.contains([email]), models.Share.recipients != [email])
        .values(recipients=func.array_remove(models.Share.recipients, email))
    )
    await db.commit()


async def list_received_shares(db: AsyncSession, email: str) -> list[models.Share]:
    """Shares naming this email, not revoked, newest first."""
    stmt = (
        select_shares()
        .where(models.Share.recipients.contains([email]), models.Share.revoked_at.is_(None))
        .order_by(models.Share.created_at.desc())
    )
    result = await db.execute(stmt)

    return with_owner_can_share(result.all())


async def list_machine_shares(db: AsyncSession, desktop_id: UUID, now: datetime) -> Sequence[models.Share]:
    """A machine's shares that are neither revoked nor expired."""
    stmt = select_shares().where(
        models.Share.desktop_id == desktop_id, models.Share.revoked_at.is_(None), models.Share.not_after > now
    )
    result = await db.execute(stmt)

    return with_owner_can_share(result.all())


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
