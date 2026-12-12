import secrets
from collections.abc import Sequence
from typing import Annotated
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from xconn import Component
from xconn.exception import ApplicationError
from xconn.types import CallDetails, Depends

from deskconn import router
from deskconn.share import helpers, models, schemas, uris
from deskconn.database.database import get_database
from deskconn.share.backend import share as share_backend
from deskconn.share.backend import sign_in as sign_in_backend

component = Component()


async def caller(details: CallDetails) -> router.Account:
    """The calling account, which must exist and be verified."""
    account = await router.account(component.session, details.authid) if details.authid else None
    if account is None:
        raise ApplicationError(uris.ERROR_USER_NOT_FOUND, f"User with authid '{details.authid}' not found")
    if not account.verified:
        raise ApplicationError(uris.ERROR_USER_NOT_VERIFIED, f"User with authid '{details.authid}' is not verified")
    return account


async def resolve(db: AsyncSession, shares: Sequence[models.Share]) -> list[models.Share]:
    """The shares with their machine and owner from the router, and whether the owner may still
    share from the machine. Deletes those whose machine or owner is gone, in case that event was
    missed. The deletions wait for the router's answers, so no write is held while it answers."""
    session = component.session
    machines, owners, roles = {}, {}, {}
    kept, gone_machines, gone_owners = [], set(), set()
    for db_share in shares:
        if db_share.desktop_id not in machines:
            machines[db_share.desktop_id] = await router.machine(session, id=db_share.desktop_id)
        if db_share.owner_email not in owners:
            owners[db_share.owner_email] = await router.account(session, db_share.owner_email)
        machine, owner = machines[db_share.desktop_id], owners[db_share.owner_email]
        if machine is None:
            gone_machines.add(db_share.desktop_id)
            continue
        # The same email signed up again is another account.
        if owner is None or owner.id != db_share.owner_id:
            gone_owners.add(db_share.owner_id)
            continue
        key = (machine.id, owner.email)
        if key not in roles:
            roles[key] = await router.role(session, machine.id, owner.email)
        db_share.desktop, db_share.owner = machine, owner
        db_share.owner_can_share = roles[key] in helpers.SHARING_ROLES
        kept.append(db_share)
    for machine_id in gone_machines:
        await share_backend.delete_machine_shares(db, machine_id)
    for owner_id in gone_owners:
        await share_backend.delete_owned_shares(db, owner_id)
    if gone_machines or gone_owners:
        await db.commit()
    return kept


async def resolve_one(db: AsyncSession, db_share: models.Share | None) -> models.Share | None:
    if db_share is None:
        return None
    shares = await resolve(db, [db_share])
    return shares[0] if shares else None


async def machine_share(db: AsyncSession, share_id: str, details: CallDetails, lock: bool = True) -> models.Share:
    """The share, resolved and then locked, when the calling machine serves it."""
    machine_authid = helpers.machine_authid(details)
    db_share = await share_backend.get_share(db, share_id)
    if db_share is not None and db_share.desktop_authid != machine_authid:
        db_share = None
    db_share = await resolve_one(db, db_share)
    if db_share is None:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")
    if lock:
        await share_backend.lock_share(db, db_share)
    return db_share


def check_available(db_share: models.Share) -> None:
    status = helpers.share_status(db_share, helpers.utcnow(), db_share.owner_can_share)
    if status != helpers.STATUS_AVAILABLE:
        raise ApplicationError(helpers.STATUS_ERRORS[status], f"Share '{db_share.id}' is {status}")


@component.register(
    "com.deskconn.share.create", response_model=schemas.ShareGet, allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER]
)
async def create(rs: schemas.ShareCreate, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await caller(details)

    db_desktop = await router.machine(component.session, authid=rs.desktop_authid)
    if db_desktop is None:
        raise ApplicationError(uris.ERROR_DESKTOP_NOT_FOUND, f"Desktop with authid '{rs.desktop_authid}' not found")

    if await router.role(component.session, db_desktop.id, db_user.email) not in helpers.SHARING_ROLES:
        raise ApplicationError(
            uris.ERROR_USER_NOT_AUTHORIZED, "Only the machine's owner and admins may share its files"
        )

    now = helpers.utcnow()
    if rs.not_before and rs.not_before >= now + helpers.MAX_TTL:
        raise ApplicationError(uris.ERROR_INVALID_ARGUMENT, "not_before must be within a year from now")
    # Default end: a week after the start (or now, if it's past), at most a year from now.
    start = max(rs.not_before or now, now)
    rs.not_after = rs.not_after or min(start + helpers.DEFAULT_TTL, now + helpers.MAX_TTL)
    if rs.not_after <= max(now, rs.not_before or now):
        raise ApplicationError(uris.ERROR_INVALID_ARGUMENT, "not_after must be later than now and not_before")
    if rs.not_after > now + helpers.MAX_TTL:
        raise ApplicationError(uris.ERROR_INVALID_ARGUMENT, "not_after must be within a year from now")

    rs.recipients = sorted(set(rs.recipients))
    if bool(rs.recipients) == (rs.auth_token_hash is not None):
        raise ApplicationError(
            uris.ERROR_INVALID_ARGUMENT, "Give auth_token_hash for a public share, or recipients for named users"
        )

    # Held until create_share commits, so the count below stays true.
    await share_backend.lock_owner_shares(db, db_user.id)
    # Shares that ended long ago are deleted here.
    await share_backend.purge_shares(db, db_user.id, now - helpers.PURGE_AFTER)
    if await share_backend.count_active_shares(db, db_user.id, now) >= helpers.MAX_ACTIVE_SHARES:
        raise ApplicationError(uris.ERROR_SHARE_LIMIT, f"At most {helpers.MAX_ACTIVE_SHARES} active shares per user")

    if await share_backend.share_exists(db, rs.id):
        raise ApplicationError(uris.ERROR_SHARE_EXISTS, f"Share with id '{rs.id}' already exists")

    if rs.content_type == models.ContentType.secret:
        # One-time by default, and no size: it would give the secret's length away.
        rs.max_downloads = rs.max_downloads or 1
        rs.size = None

    return await resolve_one(db, await share_backend.create_share(db, rs, db_user, db_desktop))


@component.register(
    "com.deskconn.share.list", response_model=schemas.ShareGet, allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER]
)
async def list_shares(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await caller(details)
    return await resolve(db, await share_backend.list_owned_shares(db, db_user.id))


@component.register(
    "com.deskconn.share.received",
    response_model=schemas.ShareInfo,
    allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER, helpers.ROLE_SHARE_SITE],
)
async def received(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await caller(details)
    return await resolve(db, await share_backend.list_received_shares(db, db_user.email))


@component.register("com.deskconn.share.revoke", allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER])
async def revoke(share_id: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await caller(details)
    db_share = await share_backend.get_share(db, share_id)
    if db_share is None or db_share.owner_id != db_user.id:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")
    await share_backend.lock_share(db, db_share)

    # The machine refuses its downloads at share.authorize, and drops it at its next share.sync.
    if db_share.revoked_at is None:
        db_share.revoked_at = helpers.utcnow()
        await db.commit()


# Only the router may publish under io.xconn.iam. resolve makes up for a missed event for owners
# and machines, not for recipients: a missed one leaves a deleted recipient's email on its shares.
@component.subscribe(router.ACCOUNT_DELETED)
async def account_deleted(account: dict, principals: list, db: Annotated[AsyncSession, Depends(get_database)]):
    email = account["email"].lower()
    await share_backend.delete_owned_shares(db, UUID(account["id"]))
    await share_backend.forget_recipient(db, email)
    await sign_in_backend.forget_account(db, email)
    await db.commit()


@component.subscribe(router.RESOURCE_DELETED)
async def machine_deleted(resource: dict, db: Annotated[AsyncSession, Depends(get_database)]):
    await share_backend.delete_machine_shares(db, UUID(resource["id"]))
    await db.commit()


@component.register(
    "com.deskconn.share.info",
    response_model=schemas.ShareInfo,
    allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER, helpers.ROLE_SHARE_SITE, helpers.ROLE_ANONYMOUS_CLI],
)
async def info(
    share_id: str,
    details: CallDetails,
    db: Annotated[AsyncSession, Depends(get_database)],
    ticket: str | None = None,
):
    """A share, for its owner, a named recipient, or the holder of a public link's ticket."""
    db_share = await resolve_one(db, await share_backend.get_share(db, share_id))
    if details.authrole == helpers.ROLE_ANONYMOUS_CLI:
        allowed = db_share is not None and db_share.auth_token_hash is not None and ticket is not None
        allowed = allowed and helpers.ticket_matches(ticket, db_share.auth_token_hash)
    else:
        db_user = await caller(details)
        allowed = db_share is not None and (db_user.id == db_share.owner_id or db_user.email in db_share.recipients)
    if not allowed:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")

    # A named share's recipient, or its owner on the share site, joins the machine's realm with this.
    if db_share.recipients:
        db_share.guest_authid = helpers.recipient_authid(db_share.id, db_user.email)
        db_share.guest_ticket = helpers.recipient_ticket(
            db_share.guest_authid, db_share.desktop_realm, helpers.utcnow()
        )
    return db_share


@component.register("com.deskconn.share.verify", response_model=schemas.ShareGuestLogin, allowed_roles=[router.ROLE])
async def verify(authid: str, ticket: str, realm: str, db: Annotated[AsyncSession, Depends(get_database)]):
    """The router's ticket check for a machine's realm: a public link's holder joins as the share
    id with the link's ticket, a named recipient as helpers.recipient_authid with share.info's."""
    db_share = await share_backend.get_share(db, helpers.share_of(authid))
    valid = db_share is not None and realm == db_share.desktop_realm and db_share.revoked_at is None
    db_share = await resolve_one(db, db_share) if valid else None
    valid = db_share is not None and db_share.owner_can_share
    if valid and authid != db_share.id:
        valid = db_share.recipient(authid) is not None
        valid = valid and helpers.recipient_ticket_valid(ticket, authid, realm, helpers.utcnow())
    elif valid:
        valid = db_share.auth_token_hash is not None and helpers.ticket_matches(ticket, db_share.auth_token_hash)
    if not valid:
        raise ApplicationError(uris.ERROR_AUTHENTICATION_FAILED, "Invalid share ticket")

    return schemas.ShareGuestLogin(authid=authid, authrole=helpers.ROLE_SHARE_GUEST)


@component.register("com.deskconn.share.authorize", response_model=schemas.ShareAuthorized, allowed_roles=[router.ROLE])
async def authorize(
    rs: schemas.ShareAuthorize, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]
):
    """Counts a download about to start; a named share's, only with a key of the recipient's."""
    # Locked only once the router has answered: on SQLite the lock holds every other write off.
    db_share = await machine_share(db, rs.share_id, details, lock=False)
    check_available(db_share)

    email = None
    if db_share.recipients:
        email = db_share.recipient(rs.recipient)
        allowed = email is not None
    else:
        allowed = rs.recipient == db_share.id
    if not allowed:
        raise ApplicationError(
            uris.ERROR_USER_NOT_AUTHORIZED, f"'{rs.recipient}' may not download share '{rs.share_id}'"
        )

    # Named recipients' keys, to check their signature in the key exchange.
    keys = await recipient_keys(email, helpers.utcnow()) if email else []
    if rs.client_key and rs.client_key not in keys:
        raise ApplicationError(uris.ERROR_USER_NOT_AUTHORIZED, f"That key isn't one of '{rs.recipient}''s")

    await share_backend.lock_share(db, db_share)
    check_available(db_share)  # read again: another download may have used it up meanwhile
    download = await share_backend.count_download(db, db_share)
    return schemas.ShareAuthorized(recipient_keys=keys, download=download, limited=db_share.max_downloads is not None)


@component.register("com.deskconn.share.release", allowed_roles=[router.ROLE])
async def release(
    share_id: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)], download: int = 0
):
    """Gives back a download that sent nothing, if it's still the latest (download 0: any)."""
    db_share = await machine_share(db, share_id, details)
    await share_backend.release_download(db, db_share, download)


@component.register("com.deskconn.share.sync", allowed_roles=[router.ROLE])
async def sync(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]) -> list[str]:
    """The calling machine's shares that are neither revoked nor expired."""
    shares = await share_backend.list_machine_shares(db, helpers.machine_authid(details), helpers.utcnow())
    return [s.id for s in await resolve(db, shares)]


async def recipient_keys(email: str, now) -> list[str]:
    """The keys a recipient may sign a download's key exchange with: its unexpired ones."""
    keys = await router.keys(component.session, email)
    return sorted(key.public_key for key in keys if not key.expired(now))


# The share site (share.deskconn.com) signing in through the web app, as OAuth's authorization code
# with PKCE (SPEC.md): the web app, signed in, gets a code for the share site's challenge and sends
# it back to the share site, which redeems it with its verifier and the key to register. So a key
# reaches an account only from the browser tab that started the sign-in.
@component.register(
    "com.deskconn.share.signin.authorize",
    response_model=schemas.SignInCode,
    allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER],
)
async def signin_authorize(
    rs: schemas.SignInAuthorize, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]
):
    db_user = await caller(details)

    now = helpers.utcnow()
    # Codes nobody redeemed are deleted here.
    await sign_in_backend.purge_sign_ins(db, now)
    code = secrets.token_urlsafe(32)
    await sign_in_backend.create_sign_in(
        db, helpers.hash_ticket(code), rs.challenge, db_user.email, now + helpers.SIGN_IN_TTL
    )
    return schemas.SignInCode(code=code)


@component.register(
    "com.deskconn.share.signin.redeem",
    response_model=schemas.SignInRedeemed,
    allowed_roles=[helpers.ROLE_ANONYMOUS_CLI],
)
async def signin_redeem(rs: schemas.SignInRedeem, db: Annotated[AsyncSession, Depends(get_database)]):
    # Taken before the verifier is checked: a wrong one uses the code up, so it can't be guessed at.
    db_sign_in = await sign_in_backend.take_sign_in(db, helpers.hash_ticket(rs.code))
    valid = db_sign_in is not None and db_sign_in.expires_at > helpers.utcnow()
    valid = valid and helpers.verifier_matches(rs.verifier, db_sign_in.challenge)
    db_user = await router.account(component.session, db_sign_in.email) if valid else None
    if db_user is None or not db_user.verified:
        raise ApplicationError(uris.ERROR_SIGN_IN_INVALID, "This sign-in has expired or was already used")

    # A key of its own role, so it can only look up shares (the router's config), not act for the account.
    key = await router.grant(
        component.session, db_user.email, rs.public_key, helpers.SHARE_SITE_KEY_NAME, helpers.ROLE_SHARE_SITE
    )
    expires_at = key.expires_at.isoformat() if key.expires_at else None
    return schemas.SignInRedeemed(authid=db_user.email, expires_at=expires_at)
