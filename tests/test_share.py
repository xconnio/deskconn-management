import typing
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from xconn._client.async_ import register_async
from xconn.exception import ApplicationError
from xconn.requests import RegisterRequest
from xconn.types import Invocation

from deskconn.share import helpers, models, uris
from deskconn.share import api
from main import app

NOW = helpers.utcnow()
SHARE_ID = "AAAAAAAAAAAAAAAAAAAAAA"
TICKET = "ticket-from-the-link"
MACHINE = "machine-1"
MACHINE_ROLE = helpers.ROLE_DESKTOP.format(authid=MACHINE)
AS_MACHINE = {"caller_authid": MACHINE, "caller_authrole": MACHINE_ROLE}
AS_ROUTER = {"caller_authrole": helpers.ROLE_ROUTER}


class Sent:
    """A request as xconn's builders make them: awaiting it sends it."""

    def __init__(self, result=None, error=None):
        self.result, self.error, self.sent = result, error, 0

    def __await__(self):
        return self.send().__await__()

    async def send(self):
        self.sent += 1
        if self.error:
            raise self.error
        return self.result


def db_depends(handler):
    """The Depends a handler declares for its `db` parameter."""
    return typing.get_type_hints(handler, include_extras=True)["db"].__metadata__[0]


class RegistrationSession:
    def __init__(self):
        self.handlers = {}

    def register(self, uri, handler):
        return RegisterRequest(uri, handler, session=self)

    async def _execute_register(self, request):
        self.handlers[request.procedure] = request.handler


def make_share(**overrides):
    owner = SimpleNamespace(id=uuid.uuid4(), name="Owner", email="owner@example.com")
    desktop = SimpleNamespace(id=uuid.uuid4(), authid=MACHINE, name="laptop", realm="realm-1", public_key="ab" * 32)
    share = SimpleNamespace(
        id=SHARE_ID,
        content_type=models.ContentType.file,
        name="report.pdf",
        size=10,
        auth_token_hash=helpers.hash_ticket(TICKET),
        recipients=[],
        not_before=None,
        not_after=NOW + timedelta(days=1),
        max_downloads=None,
        downloads=0,
        download_serial=0,
        revoked_at=None,
        created_at=NOW,
        owner=owner,
        owner_id=owner.id,
        desktop=desktop,
        desktop_id=desktop.id,
        owner_can_share=True,
    )
    for key, value in overrides.items():
        setattr(share, key, value)
    if share.recipients:
        share.auth_token_hash = None
    return share


@pytest.fixture
def db():
    return MagicMock(commit=AsyncMock())


@pytest.fixture
def is_desktop_owner_or_admin(monkeypatch):
    is_desktop_owner_or_admin = AsyncMock(return_value=True)
    monkeypatch.setattr(api.desktop_backend, "is_desktop_owner_or_admin", is_desktop_owner_or_admin)
    return is_desktop_owner_or_admin


@pytest.fixture
def router_session(monkeypatch):
    session = MagicMock()
    session.call.return_value.args.return_value = Sent(SimpleNamespace(args=[1]))
    monkeypatch.setattr(api.component, "_session", session)
    return session


@pytest.fixture
def call(monkeypatch, db, is_desktop_owner_or_admin, router_session):
    """Registers a procedure as the router would, with the database dependency replaced by db."""

    async def call(uri, args, details, kwargs=None):
        handler = api.component.procedures[uri]

        @asynccontextmanager
        async def dependency():
            yield db

        monkeypatch.setattr(db_depends(handler), "dependency", dependency)
        session = RegistrationSession()
        await register_async(session, uri, handler)
        return await session.handlers[uri](Invocation(args, kwargs or {}, details))

    return call


def use_share(monkeypatch, share):
    get_share = AsyncMock(return_value=share)
    monkeypatch.setattr(api.share_backend, "get_share", get_share)
    return get_share


async def raises(uri, call):
    with pytest.raises(ApplicationError) as error:
        await call
    assert error.value.uri == uri


def test_share_status():
    assert helpers.share_status(make_share(), NOW) == "available"
    assert helpers.share_status(make_share(revoked_at=NOW), NOW) == "revoked"
    assert helpers.share_status(make_share(), NOW, owner_can_share=False) == "revoked"
    assert helpers.share_status(make_share(not_before=NOW + timedelta(hours=1)), NOW) == "not_yet"
    assert helpers.share_status(make_share(not_after=NOW), NOW) == "expired"
    assert helpers.share_status(make_share(max_downloads=2, downloads=2), NOW) == "exhausted"
    assert helpers.share_status(make_share(max_downloads=2, downloads=1), NOW) == "available"
    # Revoked wins over every other reason.
    assert helpers.share_status(make_share(revoked_at=NOW, not_after=NOW), NOW) == "revoked"


@pytest.mark.asyncio
async def test_all_procedures_register():
    session = RegistrationSession()
    for uri, handler in app.procedures.items():
        await register_async(session, uri, handler)
    assert session.handlers.keys() == app.procedures.keys()


@pytest.mark.asyncio
async def test_verify_ticket(monkeypatch, call):
    share = make_share()
    use_share(monkeypatch, share)
    verify = "com.deskconn.share.verify"

    await raises(
        "wamp.error.not_authorized", call(verify, [SHARE_ID, TICKET, "com.deskconn"], {"caller_authrole": "x"})
    )

    for realm in ("com.deskconn", "realm-1"):
        result = await call(verify, [SHARE_ID, TICKET, realm], AS_ROUTER)
        assert result.args == [{"authid": SHARE_ID, "authrole": helpers.ROLE_SHARE_GUEST}]

    for ticket, realm in ((TICKET, "realm-2"), ("wrong", "com.deskconn")):
        await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, ticket, realm], AS_ROUTER))

    # Shares to named recipients have no ticket: they log in as themselves.
    use_share(monkeypatch, make_share(recipients=["a@example.com"]))
    await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, TICKET, "com.deskconn"], AS_ROUTER))

    # A revoked share still logs in on com.deskconn, so share.info can say so; never on the machine.
    use_share(monkeypatch, make_share(revoked_at=NOW))
    await call(verify, [SHARE_ID, TICKET, "com.deskconn"], AS_ROUTER)
    await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, TICKET, "realm-1"], AS_ROUTER))

    # An owner who lost admin can't share the machine: the link no longer logs in to it.
    use_share(monkeypatch, make_share(owner_can_share=False))
    await call(verify, [SHARE_ID, TICKET, "com.deskconn"], AS_ROUTER)
    await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, TICKET, "realm-1"], AS_ROUTER))

    use_share(monkeypatch, None)
    await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, TICKET, "com.deskconn"], AS_ROUTER))


@pytest.mark.asyncio
async def test_authorize_counts_downloads(monkeypatch, call, db):
    share = make_share(max_downloads=1)
    get_share = use_share(monkeypatch, share)
    authorize = "com.deskconn.share.authorize"

    for details in (
        {"caller_authid": "owner@example.com", "caller_authrole": "user:cryptosign"},
        # A machine role that isn't the caller's own.
        {"caller_authid": MACHINE, "caller_authrole": helpers.ROLE_DESKTOP.format(authid="machine-2")},
    ):
        await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, SHARE_ID], details))
    get_share.assert_not_awaited()

    # Another machine can't authorize this machine's share.
    other = {"caller_authid": "machine-2", "caller_authrole": helpers.ROLE_DESKTOP.format(authid="machine-2")}
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(authorize, [SHARE_ID, SHARE_ID], other))

    # Anonymous shares: the downloader is the ticket login, whose authid is the share id.
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, "someone@example.com"], AS_MACHINE))

    result = await call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE)
    # The count, for share.release to name; limited: the machine sends no thumbnails.
    assert result.args == [{"recipient_keys": [], "download": 1, "limited": True}]
    assert share.downloads == 1
    get_share.assert_awaited_with(db, SHARE_ID, for_update=True)

    await raises(uris.ERROR_SHARE_EXHAUSTED, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    assert share.downloads == 1

    # A release names the download it gives back: retried after one whose answer was lost, it gives
    # back nothing, even once a later download is counted (its number is never handed out again).
    await call("com.deskconn.share.release", [SHARE_ID], AS_MACHINE, {"download": 1})
    assert share.downloads == 0
    await call("com.deskconn.share.release", [SHARE_ID], AS_MACHINE, {"download": 1})
    assert share.downloads == 0
    again = await call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE)
    assert again.args[0]["download"] == 3
    await call("com.deskconn.share.release", [SHARE_ID], AS_MACHINE, {"download": 1})
    assert share.downloads == 1
    await call("com.deskconn.share.release", [SHARE_ID], AS_MACHINE, {"download": 3})
    assert share.downloads == 0

    # The owner is no longer the machine's owner or an admin.
    share.owner_can_share = False
    await raises(uris.ERROR_SHARE_REVOKED, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    share.owner_can_share = True

    share.not_before = NOW + timedelta(hours=1)
    await raises(uris.ERROR_SHARE_NOT_YET_AVAILABLE, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))


@pytest.mark.asyncio
async def test_authorize_named_recipients_returns_their_keys(monkeypatch, call, db):
    share = make_share(recipients=["a@example.com"])
    use_share(monkeypatch, share)
    keys = AsyncMock(return_value=["cd" * 32])
    monkeypatch.setattr(api.user_backend, "get_user_public_keys", keys)
    authorize = "com.deskconn.share.authorize"

    # Matched exactly: another account's email may differ from it only in case.
    for recipient in (SHARE_ID, "b@example.com", "A@example.com"):
        await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, recipient], AS_MACHINE))

    result = await call(authorize, [SHARE_ID, "a@example.com"], AS_MACHINE)
    assert result.args == [{"recipient_keys": ["cd" * 32], "download": 1, "limited": False}]
    assert keys.call_args.args[:2] == (db, "a@example.com")
    assert share.downloads == 1

    # Over a direct connection the machine passes the key the downloader signed with: one that
    # isn't the recipient's is refused, and not counted.
    with_key = {"client_key": "ef" * 32}
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, "a@example.com"], AS_MACHINE, with_key))
    assert share.downloads == 1
    await call(authorize, [SHARE_ID, "a@example.com"], AS_MACHINE, {"client_key": "cd" * 32})
    assert share.downloads == 2


@pytest.mark.asyncio
async def test_sync_keeps_what_may_be_downloaded_again(monkeypatch, call):
    desktop = SimpleNamespace(id=uuid.uuid4())
    monkeypatch.setattr(api.desktop_backend, "get_desktop_by_authid", AsyncMock(return_value=desktop))
    shares = [
        make_share(id="available"),
        make_share(id="later", not_before=NOW + timedelta(hours=1)),
        make_share(id="used", max_downloads=1, downloads=1),
        make_share(id="owner-lost-access", owner_can_share=False),
    ]
    monkeypatch.setattr(api.share_backend, "list_machine_shares", AsyncMock(return_value=shares))

    # Used up or the owner's access gone are blocked only for now: the machine keeps them.
    result = await call("com.deskconn.share.sync", [], AS_MACHINE)
    assert result.args == [["available", "later", "used", "owner-lost-access"]]
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call("com.deskconn.share.sync", [], {"caller_authid": MACHINE}))


@pytest.fixture
def user(monkeypatch):
    user = SimpleNamespace(id=uuid.uuid4(), email="owner@example.com", name="Owner", is_verified=True)
    monkeypatch.setattr(api.user_backend, "get_user_by_email", AsyncMock(return_value=user))
    return user


@pytest.fixture
def creating(monkeypatch, user):
    desktop = SimpleNamespace(id=uuid.uuid4(), authid=MACHINE, name="laptop", realm="realm-1")
    monkeypatch.setattr(api.desktop_backend, "get_desktop_by_authid", AsyncMock(return_value=desktop))
    monkeypatch.setattr(api.share_backend, "share_exists", AsyncMock(return_value=False))
    monkeypatch.setattr(api.share_backend, "lock_owner_shares", AsyncMock())
    purge = AsyncMock()
    monkeypatch.setattr(api.share_backend, "purge_shares", purge)
    monkeypatch.setattr(api.share_backend, "count_active_shares", AsyncMock(return_value=0))
    accounts = AsyncMock(side_effect=lambda db, emails: sorted(set(emails)))
    monkeypatch.setattr(api.user_backend, "account_emails", accounts)
    created = []

    async def create_share(db, data, user, desktop):
        created.append(data)
        return make_share(
            recipients=data.recipients,
            not_after=data.not_after,
            content_type=data.content_type,
            max_downloads=data.max_downloads,
        )

    monkeypatch.setattr(api.share_backend, "create_share", create_share)
    return SimpleNamespace(created=created, purge=purge)


@pytest.mark.asyncio
async def test_create(monkeypatch, call, user, creating, is_desktop_owner_or_admin):
    details = {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
    create = "com.deskconn.share.create"
    args = [SHARE_ID, MACHINE, "file", "report.pdf"]
    ticket = {"auth_token_hash": "a" * 64}

    # Either a link token (public) or named users, not both and not neither.
    for kwargs in ({}, {**ticket, "recipients": ["a@example.com"]}):
        await raises(uris.ERROR_INVALID_ARGUMENT, call(create, args, details, kwargs))

    past = (NOW - timedelta(minutes=1)).isoformat()
    await raises(uris.ERROR_INVALID_ARGUMENT, call(create, args, details, {**ticket, "not_after": past}))
    centuries = (NOW + timedelta(days=366)).isoformat()
    await raises(uris.ERROR_INVALID_ARGUMENT, call(create, args, details, {**ticket, "not_after": centuries}))
    # A start too far off says so, not something about an end that wasn't given.
    with pytest.raises(ApplicationError, match="not_before"):
        await call(create, args, details, {**ticket, "not_before": centuries})
    # Addresses only: a display name or spaces would match no account.
    for email in ("Bob Smith <bob@x.com>", " bob@x.com", "bob@x.com "):
        with pytest.raises(ApplicationError, match="invalid_argument"):
            await call(create, args, details, {"recipients": [email]})
    assert not creating.created

    # A start already past: the default end is a week from now, not from it.
    await call(create, args, details, {**ticket, "not_before": (NOW - timedelta(days=30)).isoformat()})
    assert creating.created.pop().not_after > helpers.utcnow() + timedelta(days=6)

    # A start late in the year: the default end is cut to a year from now.
    late = NOW + timedelta(days=362)
    await call(create, args, details, {**ticket, "not_before": late.isoformat()})
    assert late < creating.created.pop().not_after <= helpers.utcnow() + helpers.MAX_TTL

    result = await call(create, args, details, {"recipients": ["B@example.com", "a@example.com", "b@Example.com"]})
    share = creating.created[0]
    # Spelled as their accounts spell them (account_emails), not lowercased, domain included.
    assert share.recipients == ["B@example.com", "a@example.com", "b@Example.com"]
    assert share.auth_token_hash is None
    assert share.not_after > NOW + timedelta(days=6)
    assert share.max_downloads is None
    # Creating a share first deletes the owner's shares that ended over 90 days ago.
    db, owner_id, before = creating.purge.call_args.args
    assert owner_id == user.id
    assert abs((helpers.utcnow() - helpers.PURGE_AFTER) - before) < timedelta(seconds=5)
    # The link has no token: it works only for those users, once logged in.
    assert result.args[0]["status"] == "available"
    assert result.args[0]["link"] == helpers.share_link(SHARE_ID)

    # A folder's name is kept as the machine has it: it's how the folder is browsed.
    await call(create, [SHARE_ID, MACHINE, "folder", " notes "], details, ticket)
    assert creating.created[-1].name == " notes "

    # Public: the link carries a token only the sharer has, so there's no link to give back.
    result = await call(create, args, details, ticket)
    assert creating.created[-1].auth_token_hash == "a" * 64
    assert result.args[0]["link"] is None
    # The sharer builds it on the share site's address, whichever deployment this is.
    assert result.args[0]["share_url"] == helpers.SHARE_URL

    # Secrets are one-time unless asked otherwise.
    await call(create, [SHARE_ID, MACHINE, "secret", "db password"], details, {**ticket, "size": 9})
    assert creating.created[-1].max_downloads == 1
    assert creating.created[-1].size is None  # its length would give it away
    await call(create, [SHARE_ID, MACHINE, "secret", "db password"], details, {**ticket, "max_downloads": 3})
    assert creating.created[-1].max_downloads == 3

    # Members can't share the machine's files: only its owner and admins.
    is_desktop_owner_or_admin.return_value = False
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(create, args, details, ticket))

    is_desktop_owner_or_admin.return_value = True
    # A cap on active shares per user.
    monkeypatch.setattr(api.share_backend, "count_active_shares", AsyncMock(return_value=helpers.MAX_ACTIVE_SHARES))
    count = len(creating.created)
    await raises(uris.ERROR_SHARE_LIMIT, call(create, args, details, ticket))
    assert len(creating.created) == count


@pytest.mark.asyncio
async def test_info_visibility(monkeypatch, call, user, router_session):
    share = make_share()
    use_share(monkeypatch, share)
    info = "com.deskconn.share.info"
    guest = {"caller_authid": SHARE_ID, "caller_authrole": helpers.ROLE_SHARE_GUEST}

    result = await call(info, [SHARE_ID], guest)
    assert result.args[0]["realm"] == "realm-1"
    assert result.args[0]["machine_public_key"] == "ab" * 32
    assert result.args[0]["online"] is True
    assert router_session.call.call_args.args == ("wamp.session.count",)
    assert router_session.call.return_value.args.call_args.args == ([MACHINE_ROLE],)

    # A guest of another share.
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], {**guest, "caller_authid": "B" * 22}))

    use_share(monkeypatch, make_share(recipients=["a@example.com"]))
    user.id, user.email = uuid.uuid4(), "c@example.com"
    stranger = {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], stranger))

    user.email = "A@example.com"  # another account: emails are matched exactly
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], stranger))

    user.email = "a@example.com"
    router_session.call.return_value.args.return_value = Sent(error=ApplicationError("x"))
    result = await call(info, [SHARE_ID], stranger)
    assert result.args[0]["link"] == helpers.share_link(SHARE_ID)
    assert result.args[0]["online"] is None


@pytest.mark.asyncio
async def test_list_shows_status_and_named_links(monkeypatch, call, user):
    details = {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
    public = make_share(id="public")
    named = make_share(id="named", recipients=["a@example.com"])
    lost = make_share(id="lost", owner_can_share=False)  # on a machine the user may no longer share
    monkeypatch.setattr(api.share_backend, "list_owned_shares", AsyncMock(return_value=[public, named, lost]))

    result = await call("com.deskconn.share.list", [], details)
    got = {s["id"]: s for s in result.args}
    assert list(got) == ["public", "named", "lost"]
    assert got["public"]["status"] == "available" and got["public"]["link"] is None
    assert got["named"]["link"] == helpers.share_link("named")
    assert got["lost"]["status"] == "revoked"


@pytest.mark.asyncio
async def test_received_looks_up_the_callers_email(monkeypatch, call, user):
    user.email = "A@Example.com"
    shares = [make_share(id="mine", recipients=["A@Example.com"]), make_share(id="gone", owner_can_share=False)]
    received = AsyncMock(return_value=shares)
    monkeypatch.setattr(api.share_backend, "list_received_shares", received)

    result = await call(
        "com.deskconn.share.received",
        [],
        {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER},
    )
    assert received.call_args.args[1] == "A@Example.com"
    assert [(s["id"], s["status"], s["online"]) for s in result.args] == [
        ("mine", "available", None),
        ("gone", "revoked", None),
    ]
    assert result.args[0]["sender_email"] == "owner@example.com"


@pytest.mark.asyncio
async def test_revoke(monkeypatch, call, db, user, router_session):
    details = {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
    publish = Sent()
    router_session.publish.return_value.args.return_value.options.return_value = publish

    # Someone else's share, or none: not found, and nothing published.
    use_share(monkeypatch, make_share())
    await raises(uris.ERROR_SHARE_NOT_FOUND, call("com.deskconn.share.revoke", [SHARE_ID], details))
    use_share(monkeypatch, None)
    await raises(uris.ERROR_SHARE_NOT_FOUND, call("com.deskconn.share.revoke", [SHARE_ID], details))
    assert publish.sent == 0

    share = make_share(owner_id=user.id)
    get_share = use_share(monkeypatch, share)
    await call("com.deskconn.share.revoke", [SHARE_ID], details)
    get_share.assert_awaited_with(db, SHARE_ID, for_update=True)
    revoked_at = share.revoked_at
    assert revoked_at is not None
    assert router_session.publish.call_args.args == (f"com.deskconn.desktop.{MACHINE}.share.revoke",)
    assert router_session.publish.return_value.args.call_args.args == (SHARE_ID,)

    # Again: the time stays, and the machine is told again in case it missed it.
    await call("com.deskconn.share.revoke", [SHARE_ID], details)
    assert share.revoked_at == revoked_at
    assert publish.sent == 2

    # A machine that couldn't be told: the revoke is saved all the same, and syncs drop it.
    publish.error = ApplicationError("wamp.error.no_such_subscription")
    await call("com.deskconn.share.revoke", [SHARE_ID], details)


@pytest.mark.asyncio
async def test_account_emails_spells_recipients_as_their_accounts():
    from deskconn.share.backend import user as user_backend

    accounts = ["Bob@x.com", "A@example.com", "a@example.com"]
    db = MagicMock(execute=AsyncMock(return_value=MagicMock(scalars=lambda: MagicMock(all=lambda: accounts))))
    got = await user_backend.account_emails(db, ["bob@X.com", "A@EXAMPLE.com", "a@example.com", "new@x.com"])
    # One account it can be: that one. Two, and none exact: as typed, which neither can open.
    assert got == ["A@EXAMPLE.com", "Bob@x.com", "a@example.com", "new@x.com"]


@pytest.mark.asyncio
async def test_create_share_with_an_id_taken_meanwhile_says_so():
    from sqlalchemy.exc import IntegrityError

    from deskconn.share import schemas
    from deskconn.share.backend import share as share_backend

    violation = IntegrityError("insert", {}, Exception("duplicate key"))
    db = MagicMock(commit=AsyncMock(side_effect=violation))
    db.rollback = AsyncMock()
    # The id taken: share_exists finds it.
    db.execute = AsyncMock(return_value=MagicMock(scalar=lambda: True))
    data = schemas.ShareCreate(
        id=SHARE_ID, desktop_authid=MACHINE, content_type="file", name="a", auth_token_hash="a" * 64, not_after=NOW
    )
    with pytest.raises(ApplicationError) as raised:
        await share_backend.create_share(db, data, SimpleNamespace(id=uuid.uuid4()), SimpleNamespace(id=uuid.uuid4()))
    assert raised.value.message == uris.ERROR_SHARE_EXISTS
    db.rollback.assert_awaited()

    # Some other violation: raised as it is, not passed off as share_exists.
    db.execute = AsyncMock(return_value=MagicMock(scalar=lambda: False))
    with pytest.raises(IntegrityError):
        await share_backend.create_share(db, data, SimpleNamespace(id=uuid.uuid4()), SimpleNamespace(id=uuid.uuid4()))


VERIFIER = "v" * 43
SIGNIN_USER = SimpleNamespace(id=uuid.uuid4(), email="a@example.com", is_verified=True)
AS_USER = {"caller_authid": SIGNIN_USER.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
AS_SHARE_SITE = {"caller_authid": "deskconn-cli", "caller_authrole": helpers.ROLE_ANONYMOUS_CLI}


@pytest.fixture
def sign_ins(monkeypatch, router_session):
    """The sign-ins table, in memory; the account service answers the key's registration."""
    table = {}

    async def create_sign_in(_, code_hash, challenge, user, expires_at):
        table[code_hash] = SimpleNamespace(challenge=challenge, user_id=user.id, expires_at=expires_at)

    async def take_sign_in(_, code_hash):
        return table.pop(code_hash, None)

    monkeypatch.setattr(api.sign_in_backend, "purge_sign_ins", AsyncMock())
    monkeypatch.setattr(api.sign_in_backend, "create_sign_in", create_sign_in)
    monkeypatch.setattr(api.sign_in_backend, "take_sign_in", take_sign_in)
    monkeypatch.setattr(api.user_backend, "get_verified_user", AsyncMock(return_value=SIGNIN_USER))
    monkeypatch.setattr(api.user_backend, "get_user_by_id", AsyncMock(return_value=SIGNIN_USER))
    router_session.call.return_value.args.return_value = Sent(
        SimpleNamespace(args=[{"expires_at": "2027-01-01T00:00:00+00:00"}])
    )
    return table


def signin_authorize(call, challenge=None, details=AS_USER):
    return call("com.deskconn.share.signin.authorize", [challenge or helpers.pkce_challenge(VERIFIER)], details)


def signin_redeem(call, code, verifier=VERIFIER, details=AS_SHARE_SITE):
    return call("com.deskconn.share.signin.redeem", [code, verifier, "ab" * 32], details)


@pytest.mark.asyncio
async def test_sign_in_registers_the_key_with_the_verifier_once(call, sign_ins, router_session):
    code = (await signin_authorize(call)).args[0]["code"]
    # Only its hash is kept.
    assert list(sign_ins) == [helpers.hash_ticket(code)]

    result = await signin_redeem(call, code)
    assert result.args[0] == {"authid": SIGNIN_USER.email, "expires_at": "2027-01-01T00:00:00+00:00"}
    assert router_session.call.call_args.args == (helpers.PROCEDURE_ADD_PRINCIPAL,)
    assert router_session.call.return_value.args.call_args.args == (SIGNIN_USER.email, "ab" * 32)
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))


@pytest.mark.asyncio
async def test_sign_in_refuses_a_wrong_verifier_and_an_expired_code(call, sign_ins, router_session):
    code = (await signin_authorize(call)).args[0]["code"]
    # A wrong verifier uses the code up.
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code, verifier="w" * 43))
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, "made-up"))

    code = (await signin_authorize(call)).args[0]["code"]
    sign_ins[helpers.hash_ticket(code)].expires_at = helpers.utcnow()
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))
    router_session.call.assert_not_called()


@pytest.mark.asyncio
async def test_sign_in_is_authorized_by_users_and_redeemed_by_the_share_site(call, sign_ins, router_session):
    with pytest.raises(ApplicationError):
        await signin_authorize(call, challenge="short")
    with pytest.raises(ApplicationError):
        await signin_authorize(call, details=AS_SHARE_SITE)
    code = (await signin_authorize(call)).args[0]["code"]
    with pytest.raises(ApplicationError):
        await signin_redeem(call, code, details=AS_USER)
    router_session.call.assert_not_called()
