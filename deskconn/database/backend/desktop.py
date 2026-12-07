from uuid import UUID
from typing import Any
from datetime import timedelta

from sqlalchemy.orm import joinedload
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, exists, Sequence, delete, union_all, func, null, DateTime, String

from deskconn import models, schemas, helpers


async def create_desktop(
    db: AsyncSession,
    data: schemas.DesktopCreate,
    user: models.User,
    realm: str,
) -> models.Desktop:
    db_desktop = models.Desktop(**data.model_dump(), user_id=user.id, realm=realm)
    db.add(db_desktop)
    await db.commit()
    await db.refresh(db_desktop)

    await grant_user_access(db, db_desktop.id, user.id, models.DesktopAccessRole.owner)

    return db_desktop


async def desktop_exists_by_authid(db: AsyncSession, authid: str) -> bool:
    stmt = select(exists().where(models.Desktop.authid == authid))
    result = await db.execute(stmt)

    return bool(result.scalar())


async def desktop_name_unique_for_user(db: AsyncSession, name: str, user_id: UUID) -> bool:
    stmt = select(exists().where(models.Desktop.name == name).where(models.Desktop.user_id == user_id))
    result = await db.execute(stmt)

    return bool(result.scalar())


async def list_desktop_realms(db: AsyncSession) -> list[dict[str, str]]:
    rows = await db.execute(select(models.Desktop.realm, models.Desktop.authid).order_by(models.Desktop.realm))
    return [{"realm": realm, "authid": authid} for realm, authid in rows]


async def get_user_desktops(db: AsyncSession, user_id: UUID, name: str | None = None) -> Sequence[models.Desktop]:
    accessible_ids = select(models.DesktopUserAccess.desktop_id).where(models.DesktopUserAccess.user_id == user_id)

    stmt = select(models.Desktop).where(models.Desktop.id.in_(accessible_ids))

    if name is not None:
        stmt = stmt.where(models.Desktop.name == name)

    result = await db.execute(stmt)

    return result.scalars().all()


async def get_user_desktops_authid_with_authrole(
    db: AsyncSession, user_id: UUID
) -> list[tuple[str, models.DesktopAccessRole]]:
    desktops = await get_user_desktops_with_role(db, user_id)
    return [(desktop.authid, desktop.role) for desktop in desktops]


async def get_user_desktops_with_role(db: AsyncSession, user_id: UUID, name: str | None = None) -> list[models.Desktop]:
    stmt = (
        select(models.Desktop, models.DesktopUserAccess.role)
        .join(models.DesktopUserAccess, models.DesktopUserAccess.desktop_id == models.Desktop.id)
        .where(models.DesktopUserAccess.user_id == user_id)
    )
    if name is not None:
        stmt = stmt.where(models.Desktop.name == name)

    desktops = []
    for desktop, role in (await db.execute(stmt)).all():
        desktop.role = role
        desktops.append(desktop)

    return desktops


async def get_user_desktop_by_id(db: AsyncSession, desktop_id: UUID, db_user: models.User) -> models.Desktop | None:
    stmt = select(models.Desktop).where(models.Desktop.id == desktop_id).where(models.Desktop.user_id == db_user.id)
    result = await db.execute(stmt)

    return result.scalar()


async def get_desktop_by_id(db: AsyncSession, desktop_id: UUID) -> models.Desktop | None:
    stmt = select(models.Desktop).where(models.Desktop.id == desktop_id)
    result = await db.execute(stmt)

    return result.scalar()


async def update_desktop(db: AsyncSession, db_desktop: models.Desktop, data: dict[str, Any]) -> models.Desktop:
    for field, value in data.items():
        if hasattr(db_desktop, field):
            setattr(db_desktop, field, value)

    db.add(db_desktop)
    await db.commit()
    await db.refresh(db_desktop)

    return db_desktop


async def delete_desktop(db: AsyncSession, db_desktop: models.Desktop) -> None:
    await db.delete(db_desktop)
    await db.commit()


async def get_desktop_by_public_key(db: AsyncSession, authid: str, public_key: str) -> models.Desktop | None:
    stmt = select(models.Desktop).where(models.Desktop.authid == authid).where(models.Desktop.public_key == public_key)
    result = await db.execute(stmt)

    return result.scalar()


async def get_desktop_by_authid(db: AsyncSession, desktop_authid: str) -> models.Desktop | None:
    stmt = select(models.Desktop).where(models.Desktop.authid == desktop_authid)
    result = await db.execute(stmt)

    return result.scalar()


async def get_desktop_by_realm(db: AsyncSession, realm: str) -> models.Desktop | None:
    stmt = select(models.Desktop).where(models.Desktop.realm == realm)
    result = await db.execute(stmt)

    return result.scalar()


async def user_access_exists(db: AsyncSession, desktop_id: UUID, user_id: UUID) -> bool:
    stmt = select(
        exists()
        .where(models.DesktopUserAccess.desktop_id == desktop_id)
        .where(models.DesktopUserAccess.user_id == user_id)
    )
    result = await db.execute(stmt)

    return bool(result.scalar())


async def grant_user_access(
    db: AsyncSession, desktop_id: UUID, user_id: UUID, role: models.DesktopAccessRole
) -> models.DesktopUserAccess:
    db_access = models.DesktopUserAccess(desktop_id=desktop_id, user_id=user_id, role=role)
    db.add(db_access)
    await db.commit()
    await db.refresh(db_access)

    return db_access


async def get_user_access_by_id(db: AsyncSession, access_id: UUID) -> models.DesktopUserAccess | None:
    stmt = select(models.DesktopUserAccess).where(models.DesktopUserAccess.id == access_id)
    result = await db.execute(stmt)

    return result.scalar()


async def set_user_access(
    db: AsyncSession, desktop_id: UUID, user_id: UUID, role: models.DesktopAccessRole
) -> models.DesktopUserAccess:
    stmt = select(models.DesktopUserAccess).where(
        models.DesktopUserAccess.desktop_id == desktop_id,
        models.DesktopUserAccess.user_id == user_id,
    )
    result = await db.execute(stmt)
    existing = result.scalar()
    if existing:
        existing.role = role
        await db.commit()
        await db.refresh(existing)
        return existing
    return await grant_user_access(db, desktop_id, user_id, role)


async def update_user_access_role(
    db: AsyncSession, db_access: models.DesktopUserAccess, role: models.DesktopAccessRole
) -> models.DesktopUserAccess:
    db_access.role = role
    await db.commit()
    await db.refresh(db_access)

    return db_access


async def revoke_user_access(db: AsyncSession, db_access: models.DesktopUserAccess) -> list[str]:
    """Deletes db_access, and returns the authids that lost access with it: the user's (their
    email), then their own desktops', which the desktop trusted for as long as the user had
    access (see get_desktop_access_public_keys)."""
    authids = await access_authids(db, db_access.user_id)
    await db.delete(db_access)
    await db.commit()
    return authids


async def access_authids(db: AsyncSession, user_id: UUID) -> list[str]:
    """Returns the authids a user's access to a desktop applies to: the user's (their email), then
    their own desktops' (see get_desktop_access_public_keys)."""
    stmt = select(models.User.email).where(models.User.id == user_id)
    result = await db.execute(stmt)
    authid = result.scalar_one()

    stmt = select(models.Desktop.authid).where(models.Desktop.user_id == user_id)
    result = await db.execute(stmt)
    return [authid, *result.scalars().all()]


async def create_desktop_invite(
    db: AsyncSession,
    inviter: models.User,
    desktop: models.Desktop,
    role: models.DesktopAccessRole,
    expires_in_hours: int,
    invitee_user: models.User,
) -> models.DesktopInvite:
    db_invite = models.DesktopInvite(
        desktop_id=desktop.id,
        inviter_id=inviter.id,
        role=role,
        status=models.InvitationStatus.pending,
        expires_at=helpers.utcnow() + timedelta(hours=expires_in_hours),
        invitee_user_id=invitee_user.id,
    )

    db.add(db_invite)
    await db.commit()
    await db.refresh(db_invite)

    return db_invite


async def get_desktop_invite_by_id(db: AsyncSession, invite_id: UUID) -> models.DesktopInvite | None:
    stmt = select(models.DesktopInvite).where(models.DesktopInvite.id == invite_id)
    result = await db.execute(stmt)

    return result.scalar()


async def get_pending_user_invite(
    db: AsyncSession, desktop_id: UUID, invitee_user_id: UUID
) -> models.DesktopInvite | None:
    stmt = select(models.DesktopInvite).where(
        models.DesktopInvite.desktop_id == desktop_id,
        models.DesktopInvite.invitee_user_id == invitee_user_id,
        models.DesktopInvite.status == models.InvitationStatus.pending,
        models.DesktopInvite.expires_at > helpers.utcnow(),
    )
    result = await db.execute(stmt)

    return result.scalar()


async def change_desktop_invite_status(
    db: AsyncSession, invite: models.DesktopInvite, status: models.InvitationStatus
) -> None:
    invite.status = status
    await db.commit()


async def respond_to_desktop_user_invite(
    db: AsyncSession, invite: models.DesktopInvite, status: models.InvitationStatus
) -> models.DesktopUserAccess | None:
    await change_desktop_invite_status(db, invite, status)

    if status == models.InvitationStatus.accepted:
        invite.accepted_at = helpers.utcnow()
        await db.commit()

        return await grant_user_access(db, invite.desktop_id, invite.invitee_user_id, invite.role)

    return None


async def list_desktop_invites_inbox(db: AsyncSession, user: models.User) -> Sequence[models.DesktopInvite]:
    stmt = (
        select(models.DesktopInvite)
        .options(joinedload(models.DesktopInvite.desktop), joinedload(models.DesktopInvite.inviter))
        .where(
            models.DesktopInvite.invitee_user_id == user.id,
            models.DesktopInvite.status == models.InvitationStatus.pending,
        )
    )

    result = await db.execute(stmt)

    return result.scalars().unique().all()


async def list_desktop_invites_outbox(db: AsyncSession, user: models.User) -> Sequence[models.DesktopInvite]:
    stmt = (
        select(models.DesktopInvite)
        .options(joinedload(models.DesktopInvite.invitee_user))
        .where(
            models.DesktopInvite.inviter_id == user.id,
            models.DesktopInvite.status == models.InvitationStatus.pending,
        )
    )

    result = await db.execute(stmt)

    return result.scalars().unique().all()


async def list_desktop_invites(db: AsyncSession, desktop_id: UUID) -> Sequence[models.DesktopInvite]:
    stmt = (
        select(models.DesktopInvite)
        .options(joinedload(models.DesktopInvite.invitee_user), joinedload(models.DesktopInvite.inviter))
        .where(
            models.DesktopInvite.desktop_id == desktop_id,
            models.DesktopInvite.status == models.InvitationStatus.pending,
        )
    )

    result = await db.execute(stmt)

    return result.scalars().unique().all()


async def get_user_access_by_desktop_and_user(
    db: AsyncSession, desktop_id: UUID, user_id: UUID
) -> models.DesktopUserAccess | None:
    stmt = select(models.DesktopUserAccess).where(
        models.DesktopUserAccess.desktop_id == desktop_id,
        models.DesktopUserAccess.user_id == user_id,
    )
    result = await db.execute(stmt)
    return result.scalar()


async def cancel_desktop_invite(db: AsyncSession, invite: models.DesktopInvite) -> None:
    await db.delete(invite)
    await db.commit()


async def get_desktop_access_public_keys(db: AsyncSession, desktop_id: UUID) -> list[dict[str, Any]]:
    """Each user with access to the desktop, with their keys and role, a user without keys
    too. key_expires_at maps the keys that expire (login keys) to when, in Unix seconds;
    device and desktop keys don't."""
    no_expiry = null().cast(DateTime(timezone=True)).label("expires_at")
    base_users = (
        select(models.DesktopUserAccess.user_id.label("user_id"), models.DesktopUserAccess.role.label("authrole"))
        .where(models.DesktopUserAccess.desktop_id == desktop_id)
        .subquery()
    )

    principal_query = (
        select(
            models.User.email.label("authid"),
            models.Principal.public_key.label("public_key"),
            base_users.c.authrole,
            models.Principal.expires_at.label("expires_at"),
        )
        .join(base_users, models.Principal.user_id == base_users.c.user_id)
        .join(models.User, models.User.id == models.Principal.user_id)
        .where(models.Principal.expires_at > func.now())
    )

    device_query = (
        select(
            models.User.email.label("authid"),
            models.Device.public_key.label("public_key"),
            base_users.c.authrole,
            no_expiry,
        )
        .join(base_users, models.Device.user_id == base_users.c.user_id)
        .join(models.User, models.User.id == models.Device.user_id)
    )

    desktop_query = select(
        models.Desktop.authid.label("authid"),
        models.Desktop.public_key.label("public_key"),
        base_users.c.authrole,
        no_expiry,
    ).join(base_users, models.Desktop.user_id == base_users.c.user_id)

    # Every user with access, keys or not: the desktop knows who has access, not only who has keys.
    access_query = select(
        models.User.email.label("authid"),
        null().cast(String).label("public_key"),
        base_users.c.authrole,
        no_expiry,
    ).join(base_users, models.User.id == base_users.c.user_id)

    keys_union = union_all(principal_query, device_query, desktop_query, access_query).subquery()

    stmt = select(
        keys_union.c.authid, keys_union.c.public_key, keys_union.c.authrole, keys_union.c.expires_at
    ).distinct()
    result = await db.execute(stmt)

    desktop_authorizations: dict[str, dict] = {}
    never_expire: set[tuple[str, str]] = set()
    for authid, public_key, authrole, expires_at in result.all():
        if authid not in desktop_authorizations:
            desktop_authorizations[authid] = {
                "authid": authid,
                "authorized_keys": [],
                "authrole": authrole,
                "key_expires_at": {},
            }

        authorization = desktop_authorizations[authid]
        if public_key is None:
            continue
        if public_key not in authorization["authorized_keys"]:
            authorization["authorized_keys"].append(public_key)
        # a key that is also a device or desktop key doesn't expire; one listed twice expires last
        if expires_at is None:
            never_expire.add((authid, public_key))
        else:
            expiries = authorization["key_expires_at"]
            expiries[public_key] = max(int(expires_at.timestamp()), expiries.get(public_key, 0))

    for authid, public_key in never_expire:
        desktop_authorizations[authid]["key_expires_at"].pop(public_key, None)

    return list(desktop_authorizations.values())


async def has_desktop_access(db: AsyncSession, desktop_id: UUID, user_id: UUID) -> bool:
    stmt = select(
        exists()
        .where(models.DesktopUserAccess.desktop_id == desktop_id)
        .where(models.DesktopUserAccess.user_id == user_id)
    )
    result = await db.execute(stmt)

    return bool(result.scalar())


async def delete_user_desktop_access(db: AsyncSession, db_user: models.User) -> None:
    stmt = delete(models.DesktopUserAccess).where(models.DesktopUserAccess.user_id == db_user.id)
    await db.execute(stmt)


async def delete_user_desktops(db: AsyncSession, db_user: models.User) -> None:
    stmt = delete(models.Desktop).where(models.Desktop.user_id == db_user.id)
    await db.execute(stmt)


async def list_user_accesses(db: AsyncSession, desktop_id: UUID) -> Sequence[models.DesktopUserAccess]:
    stmt = (
        select(models.DesktopUserAccess)
        .options(joinedload(models.DesktopUserAccess.user))
        .where(models.DesktopUserAccess.desktop_id == desktop_id)
    )
    result = await db.execute(stmt)
    return result.scalars().unique().all()
