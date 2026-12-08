from typing import Annotated

from xconn import Component
from xconn.exception import ApplicationError
from sqlalchemy.ext.asyncio import AsyncSession
from xconn.types import Depends, CallDetails

from deskconn import schemas, uris, helpers, models, iam
from deskconn.database.database import get_database
from deskconn.database.backend import cli_login as cli_login_backend

component = Component()
# Accounts signed in with a key: the router signs in only verified ones.
ROLE_ACCOUNT = "user:cryptosign"


@component.register("com.deskconn.account.login.cli.start", response_model=schemas.CLILoginStartGet)
async def start_cli_login(
    rs: schemas.CLILoginStart, details: CallDetails, db: Annotated[AsyncSession, Depends(get_database)]
):
    # Approving would fail on it: fail now rather than leave the login pending until it expires.
    if await iam.key_exists(db, rs.public_key):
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
    # Locked until approved: a second approval waits, then finds it no longer pending.
    db_login = await cli_login_backend.get_pending_cli_login_by_user_code(db, user_code, for_update=True)
    if db_login is None:
        raise ApplicationError(uris.ERROR_CLI_LOGIN_NOT_FOUND, "This login request has expired or was already used")

    try:
        await component.session.call(iam.GRANT).args(details.authid, db_login.public_key, db_login.hostname)
    except ApplicationError as error:
        # Granted by an approval that failed after: this one approves the key already there.
        granted = error.uri == uris.ERROR_PRINCIPAL_EXISTS
        if not granted or await iam.account_key(db, details.authid, db_login.public_key) is None:
            raise
    await cli_login_backend.approve_cli_login(db, db_login, details.authid)


@component.register("com.deskconn.account.login.cli.deny", allowed_roles=[ROLE_ACCOUNT])
async def deny_cli_login(user_code: str, db: Annotated[AsyncSession, Depends(get_database)]):
    db_login = await cli_login_backend.get_pending_cli_login_by_user_code(db, user_code, for_update=True)
    if db_login is None:
        raise ApplicationError(uris.ERROR_CLI_LOGIN_NOT_FOUND, "This login request has expired or was already used")

    await cli_login_backend.deny_cli_login(db, db_login)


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

    principal = await iam.account_key(db, db_login.email, db_login.public_key)
    # Removed since it was approved: there is nothing left to sign in with.
    if principal is None:
        return schemas.CLILoginPoll(status="expired")

    return schemas.CLILoginPoll(status="approved", authid=db_login.email, expires_at=principal.expires_at)
