import secrets
from typing import Annotated

from sqlalchemy.ext.asyncio import AsyncSession
from xconn import Component
from xconn.exception import ApplicationError
from xconn.types import CallDetails, Depends

from deskconn.share import helpers, models, schemas, uris
from deskconn.database.database import get_database
from deskconn.share.backend import share as share_backend
from deskconn.share.backend import user as user_backend
from deskconn.share.backend import desktop as desktop_backend
from deskconn.share.backend import sign_in as sign_in_backend

component = Component()


@component.register(
    "com.deskconn.share.create", response_model=schemas.ShareGet, allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER]
)
async def create(rs: schemas.ShareCreate, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await user_backend.get_verified_user(db, details.authid)

    db_desktop = await desktop_backend.get_desktop_by_authid(db, rs.desktop_authid)
    if db_desktop is None:
        raise ApplicationError(uris.ERROR_DESKTOP_NOT_FOUND, f"Desktop with authid '{rs.desktop_authid}' not found")

    if not await desktop_backend.is_desktop_owner_or_admin(db, db_desktop.id, db_user.id):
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

    rs.recipients = await user_backend.account_emails(db, [str(email) for email in rs.recipients])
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

    return await share_backend.create_share(db, rs, db_user, db_desktop)


@component.register(
    "com.deskconn.share.list", response_model=schemas.ShareGet, allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER]
)
async def list_shares(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await user_backend.get_verified_user(db, details.authid)
    return await share_backend.list_owned_shares(db, db_user.id)


@component.register(
    "com.deskconn.share.received", response_model=schemas.ShareInfo, allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER]
)
async def received(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await user_backend.get_verified_user(db, details.authid)
    return await share_backend.list_received_shares(db, db_user.email)


@component.register("com.deskconn.share.revoke", allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER])
async def revoke(share_id: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_user = await user_backend.get_verified_user(db, details.authid)
    db_share = await share_backend.get_share(db, share_id, for_update=True)
    if db_share is None or db_share.owner_id != db_user.id:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")

    if db_share.revoked_at is None:
        db_share.revoked_at = helpers.utcnow()
        await db.commit()

    # Sent on a repeated revoke too, for a machine that missed it.
    await helpers.publish_to_machine(
        component.session, helpers.TOPIC_SHARE_REVOKE, db_share.desktop.authid, db_share.id
    )


@component.register(
    "com.deskconn.share.info",
    response_model=schemas.ShareInfo,
    allowed_roles=[helpers.ROLE_CRYPTOSIGN_USER, helpers.ROLE_SHARE_GUEST],
)
async def info(share_id: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_share = await share_backend.get_share(db, share_id)
    if details.authrole == helpers.ROLE_SHARE_GUEST:
        # A ticket login for this share holds its link.
        allowed = details.authid == share_id
    else:
        db_user = await user_backend.get_verified_user(db, details.authid)
        allowed = db_share is not None and (db_user.id == db_share.owner_id or db_user.email in db_share.recipients)
    if db_share is None or not allowed:
        raise ApplicationError(uris.ERROR_SHARE_NOT_FOUND, f"Share with id '{share_id}' not found")

    db_share.online = await helpers.machine_online(component.session, db_share.desktop.authid)
    return db_share


@component.register(
    "com.deskconn.share.verify", response_model=schemas.ShareGuestLogin, allowed_roles=[helpers.ROLE_ROUTER]
)
async def verify(authid: str, ticket: str, realm: str, db: Annotated[AsyncSession, Depends(get_database)]):
    """Ticket login for a public link's holder: authid is the share id."""
    # ponytail: unthrottled; tickets can't be guessed, and flooding is for the router's edge to limit.
    db_share = await share_backend.get_share(db, authid)
    valid = db_share is not None and db_share.auth_token_hash is not None
    valid = valid and helpers.ticket_matches(ticket, db_share.auth_token_hash)
    # A revoked share still logs in to com.deskconn, for share.info to say so.
    if valid and realm != helpers.CLOUD_REALM:
        valid = realm == db_share.desktop.realm and db_share.revoked_at is None and db_share.owner_can_share
    if not valid:
        raise ApplicationError(uris.ERROR_AUTHENTICATION_FAILED, "Invalid share ticket")

    return schemas.ShareGuestLogin(authid=db_share.id, authrole=helpers.ROLE_SHARE_GUEST)


@component.register("com.deskconn.share.authorize", response_model=schemas.ShareAuthorized)
async def authorize(
    rs: schemas.ShareAuthorize, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]
):
    """Counts a download about to start; a named share's, only with a key of the recipient's."""
    db_share = await share_backend.get_machine_share(db, rs.share_id, helpers.machine_authid(details))

    now = helpers.utcnow()
    status = helpers.share_status(db_share, now, db_share.owner_can_share)
    if status != helpers.STATUS_AVAILABLE:
        raise ApplicationError(helpers.STATUS_ERRORS[status], f"Share '{rs.share_id}' is {status}")

    allowed = rs.recipient in db_share.recipients if db_share.recipients else rs.recipient == db_share.id
    if not allowed:
        raise ApplicationError(
            uris.ERROR_USER_NOT_AUTHORIZED, f"'{rs.recipient}' may not download share '{rs.share_id}'"
        )

    # Named recipients' keys, to check their signature in the key exchange.
    keys = await user_backend.get_user_public_keys(db, rs.recipient, now) if db_share.recipients else []
    if rs.client_key and rs.client_key not in keys:
        raise ApplicationError(uris.ERROR_USER_NOT_AUTHORIZED, f"That key isn't one of '{rs.recipient}''s")

    download = await share_backend.count_download(db, db_share)
    return schemas.ShareAuthorized(recipient_keys=keys, download=download, limited=db_share.max_downloads is not None)


@component.register("com.deskconn.share.release")
async def release(
    share_id: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)], download: int = 0
):
    """Gives back a download that sent nothing, if it's still the latest (download 0: any)."""
    db_share = await share_backend.get_machine_share(db, share_id, helpers.machine_authid(details))
    await share_backend.release_download(db, db_share, download)


@component.register("com.deskconn.share.sync")
async def sync(details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]) -> list[str]:
    """The calling machine's shares that are neither revoked nor expired."""
    db_desktop = await desktop_backend.get_desktop_by_authid(db, helpers.machine_authid(details))
    if db_desktop is None:
        return []

    return [s.id for s in await share_backend.list_machine_shares(db, db_desktop.id, helpers.utcnow())]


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
    db_user = await user_backend.get_verified_user(db, details.authid)

    now = helpers.utcnow()
    # Codes nobody redeemed are deleted here.
    await sign_in_backend.purge_sign_ins(db, now)
    code = secrets.token_urlsafe(32)
    await sign_in_backend.create_sign_in(
        db, helpers.hash_ticket(code), rs.challenge, db_user, now + helpers.SIGN_IN_TTL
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
    db_user = await user_backend.get_user_by_id(db, db_sign_in.user_id) if valid else None
    if db_user is None or not db_user.is_verified:
        raise ApplicationError(uris.ERROR_SIGN_IN_INVALID, "This sign-in has expired or was already used")

    # The account service registers the key, and tells the user's machines about it.
    reply = await component.session.call(helpers.PROCEDURE_ADD_PRINCIPAL).args(db_user.email, rs.public_key)
    return schemas.SignInRedeemed(authid=db_user.email, expires_at=reply.args[0]["expires_at"])
