from uuid import UUID

from sqlalchemy import case, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from deskconn import models


async def can_open_desktop_share(db: AsyncSession, desktop_id: UUID, email: str) -> bool:
    """Whether the email is a recipient of a share on the desktop that can be downloaded now."""
    stmt = select(
        exists().where(
            models.Share.desktop_id == desktop_id,
            models.Share.recipients.contains([email]),
            models.Share.revoked_at.is_(None),
            models.Share.not_after > func.now(),
            or_(models.Share.not_before.is_(None), models.Share.not_before <= func.now()),
            or_(models.Share.max_downloads.is_(None), models.Share.downloads < models.Share.max_downloads),
            exists().where(
                models.DesktopUserAccess.desktop_id == models.Share.desktop_id,
                models.DesktopUserAccess.user_id == models.Share.owner_id,
                models.DesktopUserAccess.role.in_([models.DesktopAccessRole.owner, models.DesktopAccessRole.admin]),
            ),
        )
    )
    result = await db.execute(stmt)

    return bool(result.scalar())


async def forget_recipient(db: AsyncSession, email: str) -> list[tuple[str, str]]:
    """Removes a deleted user's email from shares, revoking those only for them. Returns the
    revoked (share id, machine authid)."""
    machine = select(models.Desktop.authid).where(models.Desktop.id == models.Share.desktop_id).scalar_subquery()
    revoke_stmt = (
        update(models.Share)
        .where(models.Share.recipients == [email], models.Share.revoked_at.is_(None))
        .values(revoked_at=func.now())
        .returning(models.Share.id, machine)
    )
    revoked = [(share_id, authid) for share_id, authid in (await db.execute(revoke_stmt)).all()]

    update_stmt = (
        update(models.Share)
        .where(models.Share.recipients.contains([email]), models.Share.recipients != [email])
        .values(recipients=func.array_remove(models.Share.recipients, email))
    )
    await db.execute(update_stmt)
    return revoked


async def live_owned_shares(db: AsyncSession, user_id: UUID) -> list[tuple[str, str]]:
    """Live shares owned by the user or on their machines, as (share id, machine authid)."""
    stmt = (
        select(models.Share.id, models.Desktop.authid)
        .join(models.Desktop, models.Desktop.id == models.Share.desktop_id)
        .where(
            or_(models.Share.owner_id == user_id, models.Desktop.user_id == user_id),
            models.Share.revoked_at.is_(None),
        )
    )
    return [(share_id, authid) for share_id, authid in (await db.execute(stmt)).all()]


async def adopt_recipient(db: AsyncSession, email: str) -> None:
    """Shares sent to this email in another case are for it, if it's the only verified account
    with that spelling."""
    recipient = func.unnest(models.Share.recipients).column_valued("r")
    respelled = select(case((func.lower(recipient) == func.lower(email), email), else_=recipient))
    verified = (
        select(func.count())
        .where(func.lower(models.User.email) == func.lower(email), models.User.is_verified)
        .scalar_subquery()
    )
    stmt = (
        update(models.Share)
        .where(
            models.Share.revoked_at.is_(None),
            ~models.Share.recipients.any(email),
            func.lower(email).in_(select(func.lower(recipient))),
            verified == 1,
        )
        .values(recipients=func.array(respelled.scalar_subquery()))
    )
    await db.execute(stmt)
