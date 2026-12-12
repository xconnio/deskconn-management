import contextlib
from typing import Annotated

from xconn import Component
from xconn.exception import ApplicationError
from sqlalchemy.ext.asyncio import AsyncSession
from xconn.types import Depends, CallDetails

from deskconn import schemas, uris, helpers, models, router
from deskconn.database.database import get_database
from deskconn.database.backend import cli_login as cli_login_backend

component = Component()
# Accounts signed in with a key: the router signs in only verified ones.
ROLE_ACCOUNT = "user:cryptosign"


async def live_key(public_key: str, email: str | None = None) -> router.Key | None:
    """The unexpired key, if registered (to `email`'s account, if given). An expired key is
    replaced when granted again."""
    key = await router.key(component.session, public_key)
    if key is None or key.expired(helpers.utcnow()) or (email is not None and key.email != email.lower()):
        return None
    return key


@component.register("com.deskconn.account.login.cli.start", response_model=schemas.CLILoginStartGet)
async def start_cli_login(
    rs: schemas.CLILoginStart, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]
):
    # Approving would fail on it: fail now rather than leave the login pending until it expires.
    if await live_key(rs.public_key):
        raise ApplicationError(uris.ERROR_PRINCIPAL_EXISTS, "This key is already registered")

    await cli_login_backend.delete_expired_cli_logins(db)

    device_code = helpers.generate_device_code()
    data = schemas.CLILoginCreate(
        public_key=rs.public_key,
        hostname=rs.hostname,
        purpose=rs.purpose,
        device_code_hash=helpers.hash_device_code(device_code),
        user_code=helpers.generate_user_code(),
        session_id=details.session_id,
        expires_at=helpers.cli_login_expires_at(),
    )
    db_login = await cli_login_backend.create_cli_login(db, data)

    return schemas.CLILoginStartGet(
        device_code=device_code,
        user_code=db_login.user_code,
        # No code in the link: the user types it from their terminal, so a forwarded link can't be approved.
        verification_uri=helpers.CLI_LOGIN_URL,
        expires_in=helpers.CLI_LOGIN_TTL_SECONDS,
        interval=helpers.CLI_LOGIN_POLL_INTERVAL_SECONDS,
    )


@component.register(
    "com.deskconn.account.login.cli.get", response_model=schemas.CLILoginGet, allowed_roles=[ROLE_ACCOUNT]
)
async def get_cli_login(user_code: str, db: Annotated[AsyncSession, Depends(get_database)]):
    db_login = await cli_login_backend.get_pending_cli_login_by_user_code(db, user_code)
    if db_login is None:
        raise ApplicationError(uris.ERROR_CLI_LOGIN_NOT_FOUND, "This login request has expired or was already used")

    return db_login


@component.register("com.deskconn.account.login.cli.approve", allowed_roles=[ROLE_ACCOUNT])
async def approve_cli_login(user_code: str, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]):
    db_login = await cli_login_backend.get_pending_cli_login_by_user_code(db, user_code)
    # Approved before the key is granted, so a deny can't land in between; not locked while the
    # router grants it, so a slow grant holds no lock.
    if db_login is None or not await cli_login_backend.approve_cli_login(db, db_login, details.authid):
        raise ApplicationError(uris.ERROR_CLI_LOGIN_NOT_FOUND, "This login request has expired or was already used")

    try:
        await router.grant(component.session, details.authid, db_login.public_key, db_login.hostname)
    except BaseException as error:
        # Granted by an approval whose reply got lost: this one approves the key already there.
        # Otherwise, a failed check included, the user may approve it again.
        granted = False
        if isinstance(error, ApplicationError) and error.uri == uris.ERROR_PRINCIPAL_EXISTS:
            with contextlib.suppress(Exception):
                granted = await live_key(db_login.public_key, details.authid) is not None
        if granted:
            return
        await cli_login_backend.reopen_cli_login(db, db_login, details.authid)
        raise


@component.register("com.deskconn.account.login.cli.deny", allowed_roles=[ROLE_ACCOUNT])
async def deny_cli_login(user_code: str, db: Annotated[AsyncSession, Depends(get_database)]):
    db_login = await cli_login_backend.get_pending_cli_login_by_user_code(db, user_code)
    if db_login is None or not await cli_login_backend.deny_cli_login(db, db_login):
        raise ApplicationError(uris.ERROR_CLI_LOGIN_NOT_FOUND, "This login request has expired or was already used")


@component.register("com.deskconn.account.login.cli.poll", response_model=schemas.CLILoginPoll)
async def poll_cli_login(device_code: str, db: Annotated[AsyncSession, Depends(get_database)]):
    db_login = await cli_login_backend.get_cli_login_by_device_code(db, device_code)
    # start_cli_login deletes expired logins, so one left here just answers expired.
    if db_login is None or helpers.utcnow() >= db_login.expires_at:
        return schemas.CLILoginPoll(status="expired")

    if db_login.status == models.CLILoginStatus.pending:
        return schemas.CLILoginPoll(status="pending")

    # Approved or denied: answered until it expires, so a CLI whose poll reply got lost can ask again.
    if db_login.status == models.CLILoginStatus.denied:
        return schemas.CLILoginPoll(status="denied")

    principal = await live_key(db_login.public_key, db_login.email)
    # Approved, and the router is still granting the key (or it was removed since: the login
    # then expires).
    if principal is None:
        return schemas.CLILoginPoll(status="pending")

    return schemas.CLILoginPoll(status="approved", authid=db_login.email, expires_at=principal.expires_at)
