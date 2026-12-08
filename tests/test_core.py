import asyncio
import base64
import hashlib
import json
import os
import subprocess
import typing
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import ANY, AsyncMock

import pytest
from xconn._client.async_ import _setup, register_async
from xconn.exception import ApplicationError
from xconn.quic import AsyncQUICConnection
from xconn.requests import RegisterRequest
from xconn.types import Invocation

from main import app
from deskconn import helpers, uris
from deskconn.api import auth, desktop, principal


def db_depends(handler):
    """The Depends a handler declares for its `db` parameter, in its Annotated type."""
    return typing.get_type_hints(handler, include_extras=True)["db"].__metadata__[0]


def test_password_hash_preserves_existing_credentials():
    password = "test-password"
    salt = "test-salt"
    expected = base64.b64encode(hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 1000, 32)).decode()
    assert helpers.hash_password(password, salt, helpers.LEGACY_ITERATIONS) == expected
    assert helpers.verify_password(password, salt, expected, helpers.LEGACY_ITERATIONS)
    assert not helpers.verify_password("incorrect", salt, expected, helpers.LEGACY_ITERATIONS)


def test_new_passwords_are_derived_with_more_iterations():
    password, salt = "test-password", "test-salt"
    expected = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), helpers.ITERATIONS, 32)
    assert helpers.ITERATIONS >= 600_000
    assert helpers.hash_password(password, salt) == base64.b64encode(expected).decode()


@pytest.mark.parametrize("iterations", [1000, 600_000])
def test_cra_verify_tells_the_router_each_users_iterations(iterations):
    from deskconn import schemas

    user = SimpleNamespace(
        id="6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d",
        email="a@example.com",
        name="A",
        salt="s",
        password="p",
        password_iterations=iterations,
    )
    response = schemas.CRAUser.model_validate(user).model_dump()
    assert response["iterations"] == iterations
    assert response["key_length"] == helpers.KEY_LENGTH


@pytest.mark.asyncio
async def test_setting_a_password_records_its_iterations(monkeypatch):
    from deskconn import models, schemas
    from deskconn.database.backend import user as backend

    class Session:
        def add(self, _):
            pass

        async def commit(self):
            pass

        async def refresh(self, _):
            pass

    monkeypatch.setattr(backend, "generate_and_save_otp", AsyncMock())
    created = await backend.create_user(
        Session(), schemas.UserCreate(email="a@example.com", name="A", password="Password1!")
    )
    assert created.password_iterations == helpers.ITERATIONS
    assert helpers.verify_password("Password1!", created.salt, created.password, created.password_iterations)

    old = models.User(email="b@example.com", name="B", password="x", salt="y", password_iterations=1000)
    await backend.update_user(Session(), old, {"password": "Changed1!"})
    assert old.password_iterations == helpers.ITERATIONS
    assert helpers.verify_password("Changed1!", old.salt, old.password, old.password_iterations)

    old.password_iterations = 1000
    await backend.reset_password(Session(), old, "Reset1!!")
    assert old.password_iterations == helpers.ITERATIONS
    assert helpers.verify_password("Reset1!!", old.salt, old.password, old.password_iterations)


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
    assert "com.deskconn.account.login.verify" in session.handlers
    assert "com.deskconn.desktop.attach" in session.handlers


@pytest.mark.asyncio
async def test_router_realm_inventory_requires_router_role(monkeypatch):
    database = AsyncMock()
    database.execute.return_value = [("realm-a", "machine-a"), ("realm-b", "machine-b")]

    @asynccontextmanager
    async def dependency():
        yield database

    uri = "com.deskconn.realm.list"
    handler = desktop.component.procedures[uri]
    default = db_depends(handler)
    monkeypatch.setattr(default, "dependency", dependency)
    session = RegistrationSession()
    await register_async(session, uri, handler)

    with pytest.raises(ApplicationError, match="authrole") as error:
        await session.handlers[uri](Invocation([], {}, {}))
    assert error.value.uri == "wamp.error.internal_error"
    for role in ("user:cryptosign", "trusted"):
        with pytest.raises(ApplicationError) as error:
            await session.handlers[uri](Invocation([], {}, {"caller_authrole": role}))
        assert error.value.uri == "wamp.error.not_authorized"
    database.execute.assert_not_awaited()

    invocation = Invocation([], {}, {"caller_authrole": desktop.ROUTER_AUTHROLE})
    result = await session.handlers[uri](invocation)
    assert result.args == [[{"realm": "realm-a", "authid": "machine-a"}, {"realm": "realm-b", "authid": "machine-b"}]]
    assert list(database.execute.call_args.args[0].selected_columns.keys()) == ["realm", "authid"]

    database.execute.return_value = []
    result = await session.handlers[uri](invocation)
    assert result.args == [[]]


@pytest.mark.asyncio
async def test_login_invocation_resolves_dependencies_and_preserves_errors(monkeypatch):
    database = object()

    @asynccontextmanager
    async def dependency():
        yield database

    uri = "com.deskconn.account.login"
    handler = auth.component.procedures[uri]
    default = db_depends(handler)
    monkeypatch.setattr(default, "dependency", dependency)
    user = SimpleNamespace(is_verified=True)
    lookup = AsyncMock(return_value=user)
    otp = AsyncMock()
    monkeypatch.setattr(auth.user_backend, "get_user_by_email", lookup)
    monkeypatch.setattr(auth.user_backend, "generate_and_save_otp", otp)
    session = RegistrationSession()
    await register_async(session, uri, handler)

    await session.handlers[uri](Invocation(["test@example.com"], {}, {"caller_authid": "test@example.com"}))
    lookup.assert_awaited_once_with(database, "test@example.com", for_update=True)
    otp.assert_awaited_once_with(database, user, helpers.OTP_PURPOSE_LOGIN)

    lookup.return_value = None
    with pytest.raises(ApplicationError) as error:
        await session.handlers[uri](Invocation(["missing@example.com"], {}, {"caller_authid": "missing@example.com"}))
    assert error.value.uri == uris.ERROR_USER_NOT_FOUND

    # a CRA session for one account cannot drive another account's login OTP
    lookup.reset_mock()
    with pytest.raises(ApplicationError) as error:
        await session.handlers[uri](Invocation(["victim@example.com"], {}, {"caller_authid": "test@example.com"}))
    assert error.value.uri == uris.ERROR_USER_NOT_AUTHORIZED
    lookup.assert_not_awaited()


@pytest.mark.asyncio
async def test_core_router_registration_rpc_and_publication():
    binary = os.environ.get("XCONN_TRANSPORT_PEER")
    if not binary:
        pytest.skip("Set XCONN_TRANSPORT_PEER to the Core transport_peer binary")

    process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        peer = json.loads(process.stdout.readline())
        async with await AsyncQUICConnection.connect(
            peer["quic"], server_name="localhost", certificate=bytes.fromhex(peer["quic_certificate"])
        ) as connection:
            session = await connection.open_session("realm")
            try:
                await _setup(app, session)
                await helpers.call_cloud_router_rpc(session, "echo", ["value", 42], "RPC failed")
                received = asyncio.Queue()
                subscription = await session.subscribe("account.test", received.put)
                await session.publish("account.test").args("key", "role").options(acknowledge=True, exclude_me=False)
                event = await asyncio.wait_for(received.get(), 5)
                assert event.args == ["key", "role"]
                await subscription.unsubscribe()
            finally:
                await session.close()
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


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


@pytest.mark.asyncio
async def test_account_get_preserves_caller_identity_and_response(monkeypatch):
    from uuid import UUID
    from deskconn.api import user

    uri = "com.deskconn.account.get"
    handler = user.component.procedures[uri]
    database = object()

    @asynccontextmanager
    async def dependency():
        yield database

    default = db_depends(handler)
    monkeypatch.setattr(default, "dependency", dependency)
    user_id = "b7f1a8b5-59d2-42a2-b55b-77a26505ad13"
    record = SimpleNamespace(id=UUID(user_id), email="test@example.com", name="Test User")
    lookup = AsyncMock(return_value=record)
    monkeypatch.setattr(user.user_backend, "get_user_by_email", lookup)
    session = RegistrationSession()
    await register_async(session, uri, handler)

    result = await session.handlers[uri](Invocation([], {}, {"caller_authid": "test@example.com"}))
    lookup.assert_awaited_once_with(database, "test@example.com")
    assert result.args == [{"email": "test@example.com", "name": "Test User", "id": user_id}]


@pytest.mark.asyncio
async def test_otp_is_consumed_after_successful_verification():
    from deskconn.database.backend import user as user_backend

    db = SimpleNamespace(commit=AsyncMock())
    record = SimpleNamespace(
        id=1,
        otp_hash=helpers.hash_otp("123456"),
        otp_expires_at=helpers.otp_expiry_time(),
        otp_purpose=helpers.OTP_PURPOSE_LOGIN,
        otp_verify_attempts=0,
    )
    await user_backend.verify_otp(db, record, "123456", helpers.OTP_PURPOSE_LOGIN)
    assert record.otp_hash is None and record.otp_expires_at is None and record.otp_purpose is None
    assert record.otp_send_count == 0 and record.otp_window_started_at is None
    db.commit.assert_awaited()

    # replaying the same code is rejected
    db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one=lambda: 1))
    with pytest.raises(ApplicationError) as error:
        await user_backend.verify_otp(db, record, "123456", helpers.OTP_PURPOSE_LOGIN)
    assert error.value.uri == uris.ERROR_USER_OTP_INVALID


@pytest.mark.asyncio
async def test_review_account_gets_its_fixed_code_without_email_or_limits(monkeypatch):
    from deskconn.database.backend import user as user_backend

    monkeypatch.setattr(helpers, "REVIEW_ACCOUNTS", {"review@example.com": "246810"})
    sent = []
    monkeypatch.setattr(helpers, "send_user_verification_email", lambda *args: sent.append(args))

    db = SimpleNamespace(commit=AsyncMock())
    # Within the cooldown and past the send cap: a reviewer may sign in again right away.
    record = SimpleNamespace(
        id=1,
        email="review@example.com",
        otp_last_sent_at=helpers.utcnow(),
        otp_window_started_at=helpers.utcnow(),
        otp_send_count=helpers.OTP_MAX_SENDS_PER_WINDOW,
        otp_verify_attempts=3,
    )
    await user_backend.generate_and_save_otp(db, record, helpers.OTP_PURPOSE_LOGIN)
    assert sent == []

    await user_backend.verify_otp(db, record, "246810", helpers.OTP_PURPOSE_LOGIN)
    assert record.otp_hash is None


@pytest.mark.parametrize("value", ["review@example.com", "review@example.com:12345", "review@example.com:abcdef"])
def test_review_accounts_need_an_email_and_a_six_digit_code(value):
    with pytest.raises(ValueError):
        helpers.parse_review_accounts(value)


def test_review_accounts_parse():
    assert helpers.parse_review_accounts(" a@example.com:123456, b@example.com:654321,") == {
        "a@example.com": "123456",
        "b@example.com": "654321",
    }
    assert helpers.parse_review_accounts("") == {}


def test_otp_user_lookup_locks_the_row():
    from sqlalchemy.dialects import postgresql
    from deskconn.database.backend import user as user_backend

    captured = []

    class DB:
        async def execute(self, stmt):
            captured.append(str(stmt.compile(dialect=postgresql.dialect())))
            return SimpleNamespace(scalar=lambda: None)

    asyncio.run(user_backend.get_user_by_email(DB(), "a@b.c", for_update=True))
    asyncio.run(user_backend.get_user_by_email(DB(), "a@b.c"))
    assert captured[0].endswith("FOR UPDATE")
    assert "FOR UPDATE" not in captured[1]


@pytest.mark.asyncio
async def test_desktop_access_keys_carry_login_key_expiry():
    from datetime import datetime, timezone
    from deskconn.database.backend import desktop as desktop_backend

    expires = datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    later = datetime(2027, 2, 1, tzinfo=timezone.utc)
    rows = [
        ("owner@example.com", "login", "owner", expires),
        ("owner@example.com", "phone", "owner", None),
        # a key that is both a login key and a device key doesn't expire
        ("member@example.com", "shared", "member", expires),
        ("member@example.com", "shared", "member", None),
        ("member@example.com", "login", "member", expires),
        ("member@example.com", "login", "member", later),
        ("machine-1", "desktop", "owner", None),
        # every user with access, keys or not
        ("owner@example.com", None, "owner", None),
        ("member@example.com", None, "member", None),
        ("guest@example.com", None, "member", None),
    ]
    db = SimpleNamespace(execute=AsyncMock(return_value=SimpleNamespace(all=lambda: rows)))

    result = await desktop_backend.get_desktop_access_public_keys(db, None)
    assert result == [
        {
            "authid": "owner@example.com",
            "authorized_keys": ["login", "phone"],
            "authrole": "owner",
            "key_expires_at": {"login": int(expires.timestamp())},
        },
        {
            "authid": "member@example.com",
            "authorized_keys": ["shared", "login"],
            "authrole": "member",
            "key_expires_at": {"login": int(later.timestamp())},
        },
        {"authid": "machine-1", "authorized_keys": ["desktop"], "authrole": "owner", "key_expires_at": {}},
        {"authid": "guest@example.com", "authorized_keys": [], "authrole": "member", "key_expires_at": {}},
    ]


@pytest.mark.asyncio
async def test_desktop_access_keys_say_every_user_with_access_is_listed(monkeypatch):
    listed = [{"authid": "owner@example.com", "authorized_keys": [], "authrole": "owner", "key_expires_at": {}}]
    monkeypatch.setattr(desktop.desktop_backend, "get_desktop_by_authid", AsyncMock(return_value=SimpleNamespace(id=1)))
    monkeypatch.setattr(desktop.desktop_backend, "get_desktop_access_public_keys", AsyncMock(return_value=listed))

    result = await desktop.component.procedures["com.deskconn.desktop.access.key.list"](
        SimpleNamespace(authid="machine-1"), db=object()
    )
    assert result.args == [listed]
    assert result.kwargs == {"access_complete": True}


@pytest.mark.asyncio
async def test_revoking_access_tells_the_desktop(monkeypatch):
    from deskconn import models, schemas

    owner = SimpleNamespace(id=1, email="owner@example.com")
    access = SimpleNamespace(id=2, role=models.DesktopAccessRole.member, desktop_id=3)
    monkeypatch.setattr(desktop.user_backend, "get_user_by_email", AsyncMock(return_value=owner))
    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_id", AsyncMock(return_value=access))
    monkeypatch.setattr(
        desktop.desktop_backend,
        "get_desktop_by_id",
        AsyncMock(return_value=SimpleNamespace(user_id=1, authid="machine-1")),
    )
    revoke = AsyncMock(return_value=["member@example.com", "member-machine"])
    monkeypatch.setattr(desktop.desktop_backend, "revoke_user_access", revoke)
    published = []

    class Publication:
        def __init__(self, topic):
            self.topic = topic

        def args(self, *args):
            published.append((self.topic, list(args)))
            return self

        def options(self, **_):
            return self

        def __await__(self):
            return asyncio.sleep(0).__await__()

    monkeypatch.setattr(desktop.component, "_session", SimpleNamespace(publish=Publication))

    rs = schemas.DesktopAccessRevoke(access_id="6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d")
    revoke_handler = desktop.component.procedures["com.deskconn.desktop.access.user.revoke"]
    await revoke_handler(rs, SimpleNamespace(authid="owner@example.com"), db=object())
    revoke.assert_awaited_once()
    topic = helpers.TOPIC_ACCESS_REVOKE.format(machine_id="machine-1")
    assert published == [(topic, ["member@example.com", "member-machine"])]


def capture_publications(monkeypatch, component):
    published = []

    class Publication:
        def __init__(self, topic):
            self.topic = topic

        def args(self, *args):
            published.append((self.topic, list(args)))
            return self

        def options(self, **_):
            return self

        def __await__(self):
            return asyncio.sleep(0).__await__()

    monkeypatch.setattr(component, "_session", SimpleNamespace(publish=Publication))
    return published


@pytest.mark.asyncio
@pytest.mark.parametrize("new_role", ["admin", "member"])
async def test_changing_a_role_tells_the_desktop(monkeypatch, new_role):
    from deskconn import models, schemas

    owner = SimpleNamespace(id=1, email="owner@example.com")
    access = SimpleNamespace(id=2, role=models.DesktopAccessRole.admin, desktop_id=3, user_id=4)

    async def update(_db, db_access, role):
        db_access.role = role
        return db_access

    monkeypatch.setattr(desktop.user_backend, "get_user_by_email", AsyncMock(return_value=owner))
    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_id", AsyncMock(return_value=access))
    monkeypatch.setattr(
        desktop.desktop_backend,
        "get_desktop_by_id",
        AsyncMock(return_value=SimpleNamespace(user_id=1, authid="machine-1")),
    )
    monkeypatch.setattr(desktop.desktop_backend, "update_user_access_role", update)
    authids = AsyncMock(return_value=["member@example.com", "member-machine"])
    monkeypatch.setattr(desktop.desktop_backend, "access_authids", authids)
    published = capture_publications(monkeypatch, desktop.component)

    rs = schemas.DesktopAccessRoleUpdate(access_id="6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d", role=new_role)
    handler = desktop.component.procedures["com.deskconn.desktop.access.user.update"]
    assert await handler(rs, SimpleNamespace(authid="owner@example.com"), db=object()) is access
    if new_role == "admin":
        assert published == [], "an unchanged role tells no one"
    else:
        authids.assert_awaited_once_with(ANY, 4)
        topic = helpers.TOPIC_ACCESS_ROLE.format(machine_id="machine-1")
        assert published == [(topic, ["member", "member@example.com", "member-machine"])]


@pytest.mark.asyncio
@pytest.mark.parametrize("existing_role", [None, "admin", "member"])
async def test_setting_a_role_tells_the_desktop_when_it_changes(monkeypatch, existing_role):
    from deskconn import models, schemas

    owner = SimpleNamespace(id="11111111-1111-4111-8111-111111111111", email="owner@example.com")
    user_id = "22222222-2222-4222-8222-222222222222"
    existing = None if existing_role is None else SimpleNamespace(role=models.DesktopAccessRole(existing_role))

    async def set_access(_db, _desktop_id, access_user_id, role):
        if existing is not None:
            existing.role = role
        return SimpleNamespace(user_id=access_user_id, role=role)

    monkeypatch.setattr(desktop.user_backend, "get_user_by_email", AsyncMock(return_value=owner))
    monkeypatch.setattr(
        desktop.desktop_backend,
        "get_desktop_by_id",
        AsyncMock(return_value=SimpleNamespace(user_id=owner.id, authid="machine-1")),
    )
    monkeypatch.setattr(
        desktop.desktop_backend, "get_user_access_by_desktop_and_user", AsyncMock(return_value=existing)
    )
    monkeypatch.setattr(desktop.desktop_backend, "set_user_access", set_access)
    monkeypatch.setattr(desktop.desktop_backend, "access_authids", AsyncMock(return_value=["member@example.com"]))
    published = capture_publications(monkeypatch, desktop.component)

    rs = schemas.DesktopUserAccessSet(desktop_id="33333333-3333-4333-8333-333333333333", user_id=user_id, role="member")
    handler = desktop.component.procedures["com.deskconn.desktop.access.user.set"]
    await handler(rs, SimpleNamespace(authid="owner@example.com"), db=object())
    if existing_role == "admin":
        topic = helpers.TOPIC_ACCESS_ROLE.format(machine_id="machine-1")
        assert published == [(topic, ["member", "member@example.com"])]
    else:
        assert published == [], "new access, or an unchanged role, isn't a role change"


@pytest.mark.asyncio
async def test_new_login_key_is_announced_with_its_expiry(monkeypatch):
    from datetime import datetime, timezone
    from deskconn import schemas
    from deskconn.api import principal

    expires = datetime(2027, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    record = SimpleNamespace(public_key="ab" * 32, expires_at=expires)
    monkeypatch.setattr(principal.principal_backend, "principal_exists_by_public_key", AsyncMock(return_value=False))
    monkeypatch.setattr(principal.principal_backend, "create_principal", AsyncMock(return_value=record))
    monkeypatch.setattr(
        principal.desktop_backend,
        "get_user_desktops_authid_with_authrole",
        AsyncMock(return_value=[("machine-1", "owner")]),
    )
    published = []

    class Publication:
        def __init__(self, topic):
            self.topic = topic

        def args(self, *args):
            published.append((self.topic, list(args)))
            return self

        def options(self, **_):
            return self

        def __await__(self):
            return asyncio.sleep(0).__await__()

    monkeypatch.setattr(principal.component, "_session", SimpleNamespace(publish=Publication))

    user = SimpleNamespace(id=1, email="owner@example.com")
    await principal.create_and_notify_principal(object(), schemas.PrincipalCreate(public_key="ab" * 32), user)
    assert published == [
        (
            helpers.TOPIC_KEY_ADD.format(machine_id="machine-1"),
            ["owner@example.com", "ab" * 32, "owner", int(expires.timestamp())],
        )
    ]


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

    monkeypatch.setattr(auth.iam, "key_exists", AsyncMock(return_value=False))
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

    monkeypatch.setattr(auth.iam, "key_exists", AsyncMock(return_value=True))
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
        # the key was removed between approval and this poll
        ("approved", 60, False, {"status": "expired"}),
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
    principal = SimpleNamespace(expires_at=None) if key_exists else None
    monkeypatch.setattr(auth.iam, "account_key", AsyncMock(return_value=principal))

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
    calls = []

    class Call:
        def __init__(self, uri):
            self.uri = uri

        async def args(self, *args):
            calls.append((self.uri, args))

    monkeypatch.setattr(auth.cli_login_backend, "get_pending_cli_login_by_user_code", AsyncMock(return_value=db_login))
    monkeypatch.setattr(auth.cli_login_backend, "approve_cli_login", approve)
    monkeypatch.setattr(auth.component, "_session", SimpleNamespace(call=Call))

    await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())

    assert calls == [("io.xconn.iam.principal.grant", ("owner@example.com", "ab" * 32, "laptop"))]
    assert approve.await_args.args[1:] == (db_login, "owner@example.com")


@pytest.mark.asyncio
async def test_cli_login_is_not_approved_when_the_grant_fails(monkeypatch):
    approve = AsyncMock()

    class Call:
        def __init__(self, uri):
            pass

        async def args(self, *args):
            raise ApplicationError("io.xconn.error.principal_exists")

    db_login = SimpleNamespace(public_key="ab" * 32, hostname="laptop")
    monkeypatch.setattr(auth.cli_login_backend, "get_pending_cli_login_by_user_code", AsyncMock(return_value=db_login))
    monkeypatch.setattr(auth.cli_login_backend, "approve_cli_login", approve)
    monkeypatch.setattr(auth.component, "_session", SimpleNamespace(call=Call))

    monkeypatch.setattr(auth.iam, "account_key", AsyncMock(return_value=None))
    with pytest.raises(ApplicationError):
        await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())
    approve.assert_not_awaited()

    # The key is the approver's already: an earlier approval granted it, then failed to record it.
    monkeypatch.setattr(auth.iam, "account_key", AsyncMock(return_value=SimpleNamespace()))
    await cli_login_handler("approve")("abcd-efgh", SimpleNamespace(authid="owner@example.com"), db=object())
    approve.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", ["approve_cli_login", "deny_cli_login"])
async def test_cli_login_answer_restarts_the_expiry(answer):
    """The CLI gets a full window to collect an answer, even one given at the last moment."""
    from deskconn.database.backend import cli_login

    statements = []

    class DB:
        async def execute(self, stmt):
            statements.append(stmt)

        async def commit(self):
            pass

    args = ("x@example.com",) if answer == "approve_cli_login" else ()
    await getattr(cli_login, answer)(DB(), SimpleNamespace(id=1), *args)

    [stmt] = statements
    assert stmt.compile().params["expires_at"] > helpers.utcnow()


@pytest.mark.parametrize(
    "password",
    [
        "Password1!",
        "ABCDEFG!",  # the web app needs no lowercase letter or digit
        "Abcdef1!",  # the mobile app's stricter rule
        "Paßwort!",  # a non-ASCII letter counts as a symbol, as in the web app
        "A!\U0001f600\U0001f600\U0001f600",  # 8 characters as the web app counts them
    ],
)
def test_passwords_the_apps_accept_are_accepted(password):
    from deskconn import schemas

    assert schemas.check_password_strength(password) == password


@pytest.mark.parametrize("password", ["", "Abc!e1", "Abcde1!", "password1!", "Password1", "PASSWORD12"])
def test_weak_passwords_are_refused(password):
    from pydantic import ValidationError
    from deskconn import schemas

    with pytest.raises(ValidationError):
        schemas.UserCreate(email="a@example.com", name="A", password=password)
    with pytest.raises(ValidationError):
        schemas.UserUpdate(password=password)
    with pytest.raises(ValidationError):
        schemas.PasswordReset(email="a@example.com", password=password, code="123456")
    assert schemas.UserUpdate(name="A").password is None, "an update may leave the password alone"


@pytest.mark.asyncio
async def test_account_create_refuses_a_weak_password_before_the_database(monkeypatch):
    from deskconn.api import user

    @asynccontextmanager
    async def dependency():
        yield object()

    uri = "com.deskconn.account.create"
    handler = user.component.procedures[uri]
    monkeypatch.setattr(db_depends(handler), "dependency", dependency)
    lookup = AsyncMock(return_value=None)
    create = AsyncMock(
        return_value=SimpleNamespace(id="6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d", email="a@x.io", name="A")
    )
    monkeypatch.setattr(user.user_backend, "get_user_by_email", lookup)
    monkeypatch.setattr(user.user_backend, "create_user", create)
    session = RegistrationSession()
    await register_async(session, uri, handler)

    with pytest.raises(ApplicationError) as error:
        await session.handlers[uri](Invocation(["a@x.io", "A", "password"], {}, {}))
    assert error.value.uri == "wamp.error.invalid_argument"
    lookup.assert_not_awaited()
    create.assert_not_awaited()

    await session.handlers[uri](Invocation(["a@x.io", "A", "Password1!"], {}, {}))
    create.assert_awaited_once()


class NotifyCall:
    """A desktop's notify call: it shows it unless outcome says otherwise."""

    def __init__(self, calls, uri, outcome=None):
        self.calls, self.uri, self.outcome = calls, uri, outcome

    def args(self, *args):
        self._args = list(args)
        return self

    def kwargs(self, **kwargs):
        self._kwargs = kwargs
        return self

    def __await__(self):
        return self._send().__await__()

    async def _send(self):
        self.calls.append((self.uri, self._args, self._kwargs))
        if self.outcome is not None:
            raise self.outcome


def desktop_notify_session(outcome=None):
    calls = []
    return calls, SimpleNamespace(call=lambda uri: NotifyCall(calls, uri, outcome))


@pytest.mark.asyncio
async def test_desktop_notify_calls_the_desktop():
    calls, session = desktop_notify_session()

    error = await helpers.call_desktop_notify(session, "laptop", "Claude", "Task done", "user@example.com")

    assert error is None
    assert calls == [
        (
            "com.deskconn.desktop.laptop.notify",
            ["Claude", "Task done"],
            {"data": {"sender": "user@example.com"}},
        )
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "outcome, reason",
    [
        (ApplicationError(uris.ERROR_NO_SUCH_PROCEDURE), "offline"),
        # only the desktop's error URI, not its details
        (ApplicationError("x.error.denied", "/home/someone/.config: permission denied"), "x.error.denied"),
        (RuntimeError("bridge closed"), "error"),
        (TimeoutError("socket"), "error"),
    ],
)
async def test_desktop_notify_says_why_the_desktop_was_not_reached(outcome, reason):
    _, session = desktop_notify_session(outcome)

    assert await helpers.call_desktop_notify(session, "laptop", "t", "b", "user@example.com") == reason


NOTIFY_CALLER = SimpleNamespace(authid="user@example.com")
LAPTOP = SimpleNamespace(id=10, authid="laptop", name="Laptop")
# someone else's desktop the user was invited to, as a member or admin
SHARED = SimpleNamespace(id=12, authid="shared", name="Shared")
SOMEONE_ELSES = SimpleNamespace(id=13, authid="theirs", name="Theirs")


def desktop_notify_handler(monkeypatch, call_error=None):
    user = SimpleNamespace(id=1, email=NOTIFY_CALLER.authid)
    desktops = {d.authid: d for d in [LAPTOP, SHARED, SOMEONE_ELSES]}
    # the user's access rows: as owner, admin or member
    access = {LAPTOP.id, SHARED.id}
    monkeypatch.setattr(desktop.user_backend, "get_user_by_email", AsyncMock(return_value=user))
    monkeypatch.setattr(
        desktop.desktop_backend, "get_desktop_by_authid", AsyncMock(side_effect=lambda _, authid: desktops.get(authid))
    )
    monkeypatch.setattr(
        desktop.desktop_backend,
        "has_desktop_access",
        AsyncMock(side_effect=lambda _, desktop_id, user_id: user_id == user.id and desktop_id in access),
    )
    call = AsyncMock(return_value=call_error)
    monkeypatch.setattr(desktop.helpers, "call_desktop_notify", call)
    monkeypatch.setattr(desktop.component, "_session", object())
    return desktop.component.procedures["com.deskconn.desktop.notify"], call


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [LAPTOP, SHARED])
async def test_desktop_notify_reaches_desktops_the_user_has_access_to(monkeypatch, target):
    from deskconn import schemas

    handler, call = desktop_notify_handler(monkeypatch)
    rs = schemas.DesktopNotify(target=target.authid, title="Claude", body="Task done")

    assert await handler(rs, NOTIFY_CALLER, db=object()) == {"id": target.authid, "name": target.name}
    call.assert_awaited_once_with(ANY, target.authid, "Claude", "Task done", NOTIFY_CALLER.authid)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target, uri",
    [("missing", uris.ERROR_DESKTOP_NOT_FOUND), ("theirs", uris.ERROR_USER_NOT_AUTHORIZED)],
)
async def test_desktop_notify_only_reaches_desktops_the_user_has_access_to(monkeypatch, target, uri):
    from deskconn import schemas

    handler, call = desktop_notify_handler(monkeypatch)

    with pytest.raises(ApplicationError) as error:
        await handler(schemas.DesktopNotify(target=target, body="hi"), NOTIFY_CALLER, db=object())
    assert error.value.uri == uri
    call.assert_not_awaited()


@pytest.mark.asyncio
async def test_desktop_notify_fails_when_the_desktop_was_not_reached(monkeypatch):
    from deskconn import schemas

    handler, _ = desktop_notify_handler(monkeypatch, "offline")

    with pytest.raises(ApplicationError) as error:
        await handler(schemas.DesktopNotify(target="laptop", body="hi"), NOTIFY_CALLER, db=object())
    assert error.value.uri == uris.ERROR_NOTIFICATION_FAILED
    assert error.value.args == ("Machine 'Laptop' not reached: offline",)


def test_desktop_notify_request_limits():
    from deskconn import schemas

    assert schemas.DesktopNotify(target="laptop", title="Build done").body == ""
    with pytest.raises(ValueError):
        schemas.DesktopNotify(target="laptop", title="t" * 201)
    with pytest.raises(ValueError):
        schemas.DesktopNotify(target="laptop", body="b" * 2001)


def test_received_invitation_says_who_sent_it():
    from datetime import datetime, timezone

    from deskconn import schemas

    user_id = "6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d"
    invite = SimpleNamespace(
        id=user_id,
        desktop_id=user_id,
        role="member",
        status="pending",
        expires_at=datetime.now(timezone.utc),
        created_at=datetime.now(timezone.utc),
        invitee_user_id=user_id,
        desktop=SimpleNamespace(id=user_id, name="laptop"),
        inviter=SimpleNamespace(id=user_id, email="owner@example.com", name="Owner"),
    )
    dumped = schemas.DesktopInviteInboxGet.model_validate(invite).model_dump()
    assert dumped["inviter"]["email"] == "owner@example.com"


@pytest.mark.asyncio
async def test_share_principal_is_for_verified_users_only(monkeypatch):
    add = principal.component.procedures["com.deskconn.account.share.principal.add"]
    expires = helpers.utcnow()
    register = AsyncMock(return_value=SimpleNamespace(expires_at=expires))
    monkeypatch.setattr(principal.principal_backend, "create_principal", register)
    monkeypatch.setattr(principal.principal_backend, "principal_exists_by_public_key", AsyncMock(return_value=False))
    notify = AsyncMock()
    monkeypatch.setattr(principal, "create_and_notify_principal", notify)

    user = SimpleNamespace(id=1, email="a@example.com", is_verified=False)
    monkeypatch.setattr(principal.user_backend, "get_user_by_email", AsyncMock(return_value=user))
    with pytest.raises(ApplicationError):
        await add("a@example.com", "ab" * 32, db=object())
    register.assert_not_awaited()

    user.is_verified = True
    assert await add("a@example.com", "ab" * 32, db=object()) == {"expires_at": expires.isoformat()}
    assert register.await_args.args[1].public_key == "ab" * 32 and register.await_args.args[2] is user
    # A share site key, kept from the user's machines.
    assert register.await_args.kwargs == {"share": True}
    notify.assert_not_awaited()


@pytest.mark.asyncio
async def test_share_site_may_delete_only_share_keys(monkeypatch):
    delete = principal.component.procedures["com.deskconn.account.principal.delete"]
    user = SimpleNamespace(id=1, email="a@example.com")
    monkeypatch.setattr(principal.user_backend, "get_user_by_email", AsyncMock(return_value=user))
    monkeypatch.setattr(principal.desktop_backend, "get_user_desktops", AsyncMock(return_value=[]))
    remove = AsyncMock()
    monkeypatch.setattr(principal.principal_backend, "delete_principal", remove)
    key = AsyncMock(return_value=SimpleNamespace(share=False))
    monkeypatch.setattr(principal.principal_backend, "get_user_principal", key)
    rs = principal.schemas.PrincipalCreate(public_key="ab" * 32)
    details = SimpleNamespace(authid=user.email, authrole=helpers.ROLE_SHARE_USER)

    # The account's own login key: not the share site's to remove.
    with pytest.raises(ApplicationError) as error:
        await delete(rs, details, db=object())
    assert error.value.uri == uris.ERROR_USER_NOT_AUTHORIZED
    remove.assert_not_awaited()

    key.return_value = None
    with pytest.raises(ApplicationError):
        await delete(rs, details, db=object())
    remove.assert_not_awaited()

    key.return_value = SimpleNamespace(share=True)
    await delete(rs, details, db=object())
    remove.assert_awaited_once()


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
async def test_an_expired_key_can_log_in_again():
    from deskconn import iam

    statements = []
    db = SimpleNamespace(
        execute=AsyncMock(side_effect=lambda stmt: statements.append(stmt) or SimpleNamespace(first=lambda: None))
    )
    assert not await iam.key_exists(db, "AB" * 32)
    assert "expires_at" in str(statements[0].compile())
