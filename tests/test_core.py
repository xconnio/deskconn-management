from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from xconn._client.async_ import register_async
from xconn.exception import ApplicationError
from xconn.requests import RegisterRequest
from xconn.types import Invocation

from main import app
from deskconn import helpers, router, uris
from deskconn.api import auth


class RegistrationSession:
    def __init__(self):
        self.handlers = {}

    def register(self, uri, handler):
        return RegisterRequest(uri, handler, session=self)

    async def _execute_register(self, request):
        self.handlers[request.procedure] = request.handler


@pytest.mark.asyncio
async def test_all_account_procedures_register_with_core():
    session = RegistrationSession()
    for uri, handler in app.procedures.items():
        await register_async(session, uri, handler)

    assert session.handlers.keys() == app.procedures.keys()
    assert "com.deskconn.account.login.cli.approve" in session.handlers
    assert "com.deskconn.share.verify" in session.handlers


def test_service_launcher_uses_cryptosign(monkeypatch):
    import xconn
    from main import run

    monkeypatch.setenv("ROUTER_URL", "ws://127.0.0.1:1/ws")
    monkeypatch.setenv("DESKCONN_ACCOUNT_AUTHID", "test-account-service")
    monkeypatch.setenv("DESKCONN_ACCOUNT_PRIVATE_KEY", "01" * 32)
    captured = []
    monkeypatch.setattr(xconn, "connect", lambda app, config: captured.append((app, config)))
    run()

    target, config = captured[0]
    assert target == "main:app"
    assert config.realm == "com.deskconn"
    assert config.authmethod == "cryptosign"
    assert config.authid == "test-account-service"
    assert config.private_key == "01" * 32


def cli_login_handler(name):
    return auth.component.procedures[f"com.deskconn.account.login.cli.{name}"]


def test_cli_login_purpose_defaults_to_login_for_older_clis():
    from deskconn import schemas

    assert schemas.CLILoginStart(public_key="ab" * 32, hostname="laptop").purpose == "login"
    with pytest.raises(ValueError):
        schemas.CLILoginStart(public_key="ab" * 32, hostname="laptop", purpose="other")
    with pytest.raises(ValueError):
        schemas.CLILoginStart(public_key="ab" * 32, hostname="  ")


def test_user_code_is_typed_back_in_any_case():
    code = helpers.generate_user_code()
    assert len(code) == 9 and code[4] == "-"
    assert helpers.normalize_user_code(f" {code.replace('-', '').lower()} ") == code


@pytest.mark.asyncio
async def test_cli_login_start_keeps_the_code_out_of_the_link(monkeypatch):
    from deskconn import schemas

    created = []

    async def create_cli_login(_, data):
        created.append(data)
        return SimpleNamespace(user_code=data.user_code)

    monkeypatch.setattr(auth, "live_key", AsyncMock(return_value=None))
    monkeypatch.setattr(auth.cli_login_backend, "delete_expired_cli_logins", AsyncMock())
    monkeypatch.setattr(auth.cli_login_backend, "create_cli_login", create_cli_login)

    rs = schemas.CLILoginStart(public_key="ab" * 32, hostname="laptop", purpose="attach")
    started = await cli_login_handler("start")(rs, SimpleNamespace(session_id=7), db=object())

    [data] = created
    assert data.session_id == 7 and data.public_key == "ab" * 32 and data.purpose == "attach"
    assert data.device_code_hash == helpers.hash_device_code(started.device_code)
    assert started.user_code == data.user_code
    assert started.user_code not in started.verification_uri


@pytest.mark.asyncio
async def test_cli_login_start_rejects_a_registered_key(monkeypatch):
    from deskconn import schemas

    monkeypatch.setattr(auth, "live_key", AsyncMock(return_value=object()))
    rs = schemas.CLILoginStart(public_key="ab" * 32, hostname="laptop")
    with pytest.raises(ApplicationError) as e:
        await cli_login_handler("start")(rs, SimpleNamespace(session_id=7), db=object())
    assert e.value.uri == uris.ERROR_PRINCIPAL_EXISTS


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status, expires_in, key_exists, answer",
    [
        ("pending", 60, True, {"status": "pending"}),
        ("pending", -1, True, {"status": "expired"}),
        ("denied", 60, True, {"status": "denied"}),
        ("approved", 60, True, {"status": "approved", "authid": "owner@example.com"}),
        # approved, and the router is still granting the key (or it was removed since)
        ("approved", 60, False, {"status": "pending"}),
    ],
)
async def test_cli_login_poll(monkeypatch, status, expires_in, key_exists, answer):
    from datetime import timedelta
    from deskconn import models

    db_login = SimpleNamespace(
        status=models.CLILoginStatus(status),
        expires_at=helpers.utcnow() + timedelta(seconds=expires_in),
        public_key="ab" * 32,
        email="owner@example.com",
    )
    monkeypatch.setattr(auth.cli_login_backend, "get_cli_login_by_device_code", AsyncMock(return_value=db_login))
    key = SimpleNamespace(expires_at=None) if key_exists else None
    monkeypatch.setattr(auth, "live_key", AsyncMock(return_value=key))

    for _ in range(2):  # asking again, after a lost reply, gets the same answer
        result = await cli_login_handler("poll")("device-code", db=object())
        assert result.model_dump(exclude_none=True) == answer


@pytest.mark.asyncio
async def test_cli_login_unknown_device_code_is_expired(monkeypatch):
    monkeypatch.setattr(auth.cli_login_backend, "get_cli_login_by_device_code", AsyncMock(return_value=None))
    assert (await cli_login_handler("poll")("unknown", db=object())).status == "expired"


@pytest.mark.asyncio
async def test_cli_login_approve_grants_the_started_key(monkeypatch):
    db_login = SimpleNamespace(public_key="ab" * 32, hostname="laptop")
    approve = AsyncMock()
    grant = AsyncMock()
    monkeypatch.setattr(auth.cli_login_backend, "get_pending_cli_login_by_user_code", AsyncMock(return_value=db_login))
    monkeypatch.setattr(auth.cli_login_backend, "approve_cli_login", approve)
    monkeypatch.setattr(auth.component, "_session", session := object())
    monkeypatch.setattr(router, "grant", grant)

    await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())

    grant.assert_awaited_once_with(session, "owner@example.com", "ab" * 32, "laptop")
    assert approve.await_args.args[1:] == (db_login, "owner@example.com")


@pytest.mark.asyncio
async def test_cli_login_is_reopened_when_the_grant_fails(monkeypatch):
    reopen = AsyncMock()
    db_login = SimpleNamespace(public_key="ab" * 32, hostname="laptop")
    monkeypatch.setattr(auth.cli_login_backend, "get_pending_cli_login_by_user_code", AsyncMock(return_value=db_login))
    monkeypatch.setattr(auth.cli_login_backend, "approve_cli_login", AsyncMock(return_value=True))
    monkeypatch.setattr(auth.cli_login_backend, "reopen_cli_login", reopen)
    monkeypatch.setattr(auth.component, "_session", object())
    grant = AsyncMock(side_effect=ApplicationError("io.xconn.error.principal_exists"))
    monkeypatch.setattr(router, "grant", grant)

    monkeypatch.setattr(auth, "live_key", AsyncMock(return_value=None))
    with pytest.raises(ApplicationError):
        await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())
    reopen.assert_awaited_once()

    # The key is the approver's already: an earlier approval granted it, and its reply got lost.
    reopen.reset_mock()
    monkeypatch.setattr(auth, "live_key", AsyncMock(return_value=SimpleNamespace()))
    await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())
    reopen.assert_not_awaited()

    # Unable to check: put back all the same.
    monkeypatch.setattr(auth, "live_key", AsyncMock(side_effect=ApplicationError("wamp.error.canceled")))
    with pytest.raises(ApplicationError):
        await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())
    reopen.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["approve", "deny"])
async def test_a_cli_login_answered_meanwhile_is_not_answered_again(monkeypatch, name):
    db_login = SimpleNamespace(public_key="ab" * 32, hostname="laptop")
    monkeypatch.setattr(auth.cli_login_backend, "get_pending_cli_login_by_user_code", AsyncMock(return_value=db_login))
    monkeypatch.setattr(auth.cli_login_backend, f"{name}_cli_login", AsyncMock(return_value=False))
    monkeypatch.setattr(auth.component, "_session", SimpleNamespace(call=None))

    args = (SimpleNamespace(authid="owner@example.com"),) if name == "approve" else ()
    with pytest.raises(ApplicationError) as error:
        await cli_login_handler(name)("abcd-efgh", *args, db=object())
    assert error.value.uri == uris.ERROR_CLI_LOGIN_NOT_FOUND


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["approve_cli_login", "deny_cli_login"])
async def test_cli_login_answer_restarts_the_expiry(answer):
    """The CLI gets a full window to collect an answer, even one given at the last moment."""
    from deskconn.database.backend import cli_login

    statements = []

    class DB:
        async def execute(self, stmt):
            statements.append(stmt)
            return SimpleNamespace(rowcount=1)

        async def commit(self):
            pass

    args = ("x@example.com",) if answer == "approve_cli_login" else ()
    await getattr(cli_login, answer)(DB(), SimpleNamespace(id=1), *args)

    [stmt] = statements
    assert stmt.compile().params["expires_at"] > helpers.utcnow()


@pytest.mark.asyncio
async def test_only_signed_in_accounts_answer_cli_logins():
    for name in ("get", "approve", "deny"):
        session = RegistrationSession()
        uri = f"com.deskconn.account.login.cli.{name}"
        await register_async(session, uri, cli_login_handler(name))
        details = {"caller_authid": "deskconn-cli", "caller_authrole": "xconnio:deskconn:app:cli"}
        with pytest.raises(ApplicationError) as error:
            await session.handlers[uri](Invocation(["abcd-efgh"], {}, details))
        assert error.value.uri == "wamp.error.not_authorized"


@pytest.mark.asyncio
async def test_only_a_live_key_of_the_account_counts(monkeypatch):
    from datetime import timedelta

    monkeypatch.setattr(auth.component, "_session", object())
    keys = {
        "aa" * 32: router.Key(email="a@example.com", public_key="aa" * 32, expires_at=None, role=None),
        "bb" * 32: router.Key(
            email="a@example.com", public_key="bb" * 32, expires_at=helpers.utcnow() - timedelta(minutes=1), role=None
        ),
    }

    async def key(_, public_key):
        return keys.get(public_key.lower())

    monkeypatch.setattr(router, "key", key)
    assert await auth.live_key("AA" * 32) is keys["aa" * 32]
    assert await auth.live_key("aa" * 32, "A@example.com") is keys["aa" * 32]
    assert await auth.live_key("aa" * 32, "b@example.com") is None
    # An expired key can log in again: it's granted anew.
    assert await auth.live_key("bb" * 32) is None
    assert await auth.live_key("cc" * 32) is None
