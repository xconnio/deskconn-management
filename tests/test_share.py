import typing
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from xconn._client.async_ import register_async
from xconn.exception import ApplicationError
from xconn.requests import RegisterRequest
from xconn.types import Invocation

from deskconn import router
from deskconn.share import helpers, models, uris
from deskconn.share import api
from main import app

NOW = helpers.utcnow()
SHARE_ID = "AAAAAAAAAAAAAAAAAAAAAA"
TICKET = "ticket-from-the-link"
MACHINE = "machine-1"
AS_ROUTER = {"caller_authid": "xconn-iam", "caller_authrole": router.ROLE}


def forwarded(authid, authrole):
    """A call the router forwarded from a machine's realm."""
    return {**AS_ROUTER, "forward_for": [{"session": 1, "authid": authid, "authrole": authrole, "realm": "realm-1"}]}


AS_MACHINE = forwarded(MACHINE, helpers.ROLE_MACHINE)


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


class FakeRouter:
    """The router's accounts, machines, roles and keys, as its procedures answer them."""

    def __init__(self):
        self.accounts, self.machines, self.roles, self.keys, self.grants = {}, {}, {}, {}, []

    def account(self, email, name="Owner", verified=True):
        account = router.Account(id=uuid.uuid4(), email=email, name=name, verified=verified)
        self.accounts[email] = account
        return account

    def machine(self, owner, authid=MACHINE, role="owner"):
        machine = router.Machine(
            id=uuid.uuid4(), authid=authid, name="laptop", public_key="ab" * 32, realm=f"realm-{uuid.uuid4()}"
        )
        self.machines[machine.id] = machine
        self.roles[(machine.id, owner.email)] = role
        return machine

    def install(self, monkeypatch):
        async def account(_, email):
            return self.accounts.get(email.lower())

        async def machine(_, *, id=None, authid=None):
            return next((m for m in self.machines.values() if m.id == id or m.authid == authid), None)

        async def role(_, machine_id, email):
            return self.roles.get((machine_id, email.lower()))

        async def keys(_, email):
            return self.keys.get(email.lower(), [])

        async def grant(_, email, public_key, name, role=None):
            self.grants.append((email, public_key, name, role))
            return self.granted

        for name, fake in (("account", account), ("machine", machine), ("role", role), ("keys", keys)):
            monkeypatch.setattr(router, name, fake)
        monkeypatch.setattr(router, "grant", grant)
        self.granted = router.Key(email="", public_key="", expires_at=None, role=None)


@pytest.fixture(autouse=True)
def fake_router(monkeypatch):
    fake = FakeRouter()
    fake.install(monkeypatch)
    global ROUTER, OWNER
    ROUTER, OWNER = fake, fake.account("owner@example.com")
    return fake


def make_share(owner_can_share=True, **overrides):
    owner = overrides.pop("owner", OWNER)
    desktop = ROUTER.machine(owner, role="owner" if owner_can_share else "member")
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
        owner_id=owner.id,
        owner_email=owner.email,
        desktop_id=desktop.id,
        desktop_authid=MACHINE,
        desktop_realm=desktop.realm,
    )
    for key, value in overrides.items():
        setattr(share, key, value)
    if share.recipients:
        share.auth_token_hash = None
    share.recipient = lambda authid: models.Share.recipient(share, authid)
    return share


@pytest.fixture
def db():
    return MagicMock(commit=AsyncMock())


@pytest.fixture
def call(monkeypatch, db):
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
    get_share.lock = AsyncMock()
    monkeypatch.setattr(api.share_backend, "lock_share", get_share.lock)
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
    verify, realm = "com.deskconn.share.verify", share.desktop_realm

    await raises("wamp.error.not_authorized", call(verify, [SHARE_ID, TICKET, realm], {"caller_authrole": "x"}))

    result = await call(verify, [SHARE_ID, TICKET, realm], AS_ROUTER)
    assert result.args == [{"authid": SHARE_ID, "authrole": helpers.ROLE_SHARE_GUEST}]

    for ticket, realm_ in ((TICKET, "realm-2"), ("wrong", realm)):
        await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, ticket, realm_], AS_ROUTER))

    # Revoked, or its owner lost admin and so can't share the machine: the link no longer logs in.
    for share in (make_share(revoked_at=NOW), make_share(owner_can_share=False), None):
        use_share(monkeypatch, share)
        realm_ = share.desktop_realm if share else realm
        await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [SHARE_ID, TICKET, realm_], AS_ROUTER))


@pytest.mark.asyncio
async def test_verify_named_recipient_ticket(monkeypatch, call):
    share = make_share(recipients=["a@example.com"])
    get_share = use_share(monkeypatch, share)
    verify, realm = "com.deskconn.share.verify", share.desktop_realm
    authid = helpers.recipient_authid(SHARE_ID, "a@example.com")
    ticket = helpers.recipient_ticket(authid, realm, helpers.utcnow())

    result = await call(verify, [authid, ticket, realm], AS_ROUTER)
    assert result.args == [{"authid": authid, "authrole": helpers.ROLE_SHARE_GUEST}]
    assert get_share.call_args.args[1] == SHARE_ID

    other = helpers.recipient_authid(SHARE_ID, "b@example.com")
    expired = helpers.recipient_ticket(authid, realm, helpers.utcnow() - helpers.RECIPIENT_TICKET_TTL)
    for authid_, ticket_, realm_ in (
        (other, helpers.recipient_ticket(other, realm, helpers.utcnow()), realm),
        (authid, ticket, "realm-2"),
        (authid, expired, realm),
    ):
        await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [authid_, ticket_, realm_], AS_ROUTER))

    # No longer a recipient.
    share.recipients = ["b@example.com"]
    await raises(uris.ERROR_AUTHENTICATION_FAILED, call(verify, [authid, ticket, realm], AS_ROUTER))


@pytest.mark.asyncio
async def test_authorize_counts_downloads(monkeypatch, call, db):
    share = make_share(max_downloads=1)
    get_share = use_share(monkeypatch, share)
    authorize = "com.deskconn.share.authorize"

    # Only the router calls it, and only for a machine's daemon.
    as_user = {"caller_authid": "owner@example.com", "caller_authrole": "user:cryptosign"}
    await raises("wamp.error.not_authorized", call(authorize, [SHARE_ID, SHARE_ID], as_user))
    for details in (forwarded("owner@example.com", "owner"), AS_ROUTER):
        await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, SHARE_ID], details))
    get_share.assert_not_awaited()

    # Another machine can't authorize this machine's share.
    other = forwarded("machine-2", helpers.ROLE_MACHINE)
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(authorize, [SHARE_ID, SHARE_ID], other))

    # Anonymous shares: the downloader is the ticket login, whose authid is the share id.
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, "someone@example.com"], AS_MACHINE))

    result = await call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE)
    # The count, for share.release to name; limited: the machine sends no thumbnails.
    assert result.args == [{"recipient_keys": [], "download": 1, "limited": True}]
    assert share.downloads == 1
    get_share.assert_awaited_with(db, SHARE_ID)
    get_share.lock.assert_awaited_with(db, share)

    await raises(uris.ERROR_SHARE_EXHAUSTED, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    assert share.downloads == 1

    # Used up by another download while the router answered: checked again once locked.
    share.downloads = 0

    async def used_up(_, locked):
        locked.downloads = 1

    get_share.lock.side_effect = used_up
    await raises(uris.ERROR_SHARE_EXHAUSTED, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    get_share.lock.side_effect = None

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
    ROUTER.roles[(share.desktop_id, OWNER.email)] = "member"
    await raises(uris.ERROR_SHARE_REVOKED, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    ROUTER.roles[(share.desktop_id, OWNER.email)] = "owner"

    # The machine was deleted: its shares go, even if that event was missed.
    monkeypatch.setattr(api.share_backend, "delete_machine_shares", deleted := AsyncMock())
    del ROUTER.machines[share.desktop_id]
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))
    deleted.assert_awaited_once_with(db, share.desktop_id)
    ROUTER.machine(OWNER)
    share.desktop_id = next(iter(ROUTER.machines))

    share.not_before = NOW + timedelta(hours=1)
    await raises(uris.ERROR_SHARE_NOT_YET_AVAILABLE, call(authorize, [SHARE_ID, SHARE_ID], AS_MACHINE))


@pytest.mark.asyncio
async def test_authorize_named_recipients_returns_their_keys(monkeypatch, call, db):
    share = make_share(recipients=["a@example.com"])
    use_share(monkeypatch, share)
    ROUTER.keys["a@example.com"] = [
        router.Key(email="a@example.com", public_key="cd" * 32, expires_at=None, role=None),
        router.Key(email="a@example.com", public_key="ee" * 32, expires_at=NOW - timedelta(days=1), role=None),
    ]
    recipient = helpers.recipient_authid(SHARE_ID, "a@example.com")
    authorize = "com.deskconn.share.authorize"

    # Matched exactly: another account's email may differ from it only in case.
    others = [helpers.recipient_authid(SHARE_ID, email) for email in ("b@example.com", "A@example.com")]
    another_share = helpers.recipient_authid("B" * 22, "a@example.com")
    for downloader in (SHARE_ID, "a@example.com", *others, another_share):
        await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, downloader], AS_MACHINE))

    # Expired keys are left out.
    result = await call(authorize, [SHARE_ID, recipient], AS_MACHINE)
    assert result.args == [{"recipient_keys": ["cd" * 32], "download": 1, "limited": False}]
    assert share.downloads == 1

    # Over a direct connection the machine passes the key the downloader signed with: one that
    # isn't the recipient's is refused, and not counted.
    with_key = {"client_key": "ef" * 32}
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(authorize, [SHARE_ID, recipient], AS_MACHINE, with_key))
    assert share.downloads == 1
    await call(authorize, [SHARE_ID, recipient], AS_MACHINE, {"client_key": "cd" * 32})
    assert share.downloads == 2


@pytest.mark.asyncio
async def test_sync_keeps_what_may_be_downloaded_again(monkeypatch, call):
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
    # Only the router calls it, for a machine's daemon: not for anyone else in its realm.
    as_machine = {"caller_authid": MACHINE, "caller_authrole": helpers.ROLE_MACHINE}
    await raises("wamp.error.not_authorized", call("com.deskconn.share.sync", [], as_machine))
    as_owner = forwarded("owner@example.com", "owner")
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call("com.deskconn.share.sync", [], as_owner))
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call("com.deskconn.share.sync", [], AS_ROUTER))


@pytest.fixture
def user():
    return OWNER


@pytest.fixture
def creating(monkeypatch, user):
    desktop = ROUTER.machine(user)
    monkeypatch.setattr(api.share_backend, "share_exists", AsyncMock(return_value=False))
    monkeypatch.setattr(api.share_backend, "lock_owner_shares", AsyncMock())
    purge = AsyncMock()
    monkeypatch.setattr(api.share_backend, "purge_shares", purge)
    monkeypatch.setattr(api.share_backend, "count_active_shares", AsyncMock(return_value=0))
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
    return SimpleNamespace(created=created, purge=purge, desktop=desktop)


@pytest.mark.asyncio
async def test_create(monkeypatch, call, user, creating):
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
    # Lowercased, as the router's accounts are, so one who signs up later matches.
    assert share.recipients == ["a@example.com", "b@example.com"]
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
    ROUTER.roles[(creating.desktop.id, user.email)] = "member"
    await raises(uris.ERROR_USER_NOT_AUTHORIZED, call(create, args, details, ticket))
    ROUTER.roles[(creating.desktop.id, user.email)] = "admin"
    await call(create, args, details, ticket)

    # A cap on active shares per user.
    monkeypatch.setattr(api.share_backend, "count_active_shares", AsyncMock(return_value=helpers.MAX_ACTIVE_SHARES))
    count = len(creating.created)
    await raises(uris.ERROR_SHARE_LIMIT, call(create, args, details, ticket))
    assert len(creating.created) == count


@pytest.mark.asyncio
async def test_info_visibility(monkeypatch, call, user):
    share = make_share()
    use_share(monkeypatch, share)
    info = "com.deskconn.share.info"
    share_site = {"caller_authid": "deskconn-cli", "caller_authrole": helpers.ROLE_ANONYMOUS_CLI}

    # A public link's holder looks it up with the link's ticket.
    result = await call(info, [SHARE_ID], share_site, {"ticket": TICKET})
    assert result.args[0]["realm"] == share.desktop_realm
    assert result.args[0]["machine_public_key"] == "ab" * 32
    assert result.args[0]["sender_name"] == "Owner"
    assert result.args[0]["guest_ticket"] is None
    for kwargs in ({}, {"ticket": "wrong"}):
        await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], share_site, kwargs))

    share = make_share(recipients=["a@example.com"])
    use_share(monkeypatch, share)
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], share_site, {"ticket": TICKET}))

    def as_(email, role=helpers.ROLE_CRYPTOSIGN_USER):
        return {"caller_authid": email, "caller_authrole": role}

    ROUTER.account("c@example.com")
    await raises(uris.ERROR_SHARE_NOT_FOUND, call(info, [SHARE_ID], as_("c@example.com")))
    # A named recipient gets a ticket to join the machine's realm with, with its key or the share site's.
    ROUTER.account("a@example.com")
    for role in (helpers.ROLE_CRYPTOSIGN_USER, helpers.ROLE_SHARE_SITE):
        result = await call(info, [SHARE_ID], as_("a@example.com", role))
        assert result.args[0]["link"] == helpers.share_link(SHARE_ID)
        authid = result.args[0]["guest_authid"]
        assert authid == helpers.recipient_authid(SHARE_ID, "a@example.com")
        ticket = result.args[0]["guest_ticket"]
        assert helpers.recipient_ticket_valid(ticket, authid, share.desktop_realm, helpers.utcnow())

    # The owner too: the share site's key can't join the machine's realm.
    use_share(monkeypatch, make_share(recipients=["a@example.com"]))
    result = await call(info, [SHARE_ID], as_(OWNER.email, helpers.ROLE_SHARE_SITE))
    assert result.args[0]["guest_authid"] == helpers.recipient_authid(SHARE_ID, OWNER.email)
    # A public share has none: its link's ticket joins.
    use_share(monkeypatch, make_share())
    assert (await call(info, [SHARE_ID], as_(OWNER.email))).args[0]["guest_ticket"] is None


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
    ROUTER.account("a@example.com")
    shares = [make_share(id="mine", recipients=["a@example.com"]), make_share(id="gone", owner_can_share=False)]
    received = AsyncMock(return_value=shares)
    monkeypatch.setattr(api.share_backend, "list_received_shares", received)

    result = await call(
        "com.deskconn.share.received",
        [],
        {"caller_authid": "a@example.com", "caller_authrole": helpers.ROLE_SHARE_SITE},
    )
    assert received.call_args.args[1] == "a@example.com"
    assert [(s["id"], s["status"]) for s in result.args] == [("mine", "available"), ("gone", "revoked")]
    assert result.args[0]["sender_email"] == "owner@example.com"


@pytest.mark.asyncio
async def test_revoke(monkeypatch, call, db, user):
    details = {"caller_authid": user.email, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}

    # Someone else's share, or none: not found, and not locked.
    others = use_share(monkeypatch, make_share(owner=ROUTER.account("other@example.com")))
    await raises(uris.ERROR_SHARE_NOT_FOUND, call("com.deskconn.share.revoke", [SHARE_ID], details))
    others.lock.assert_not_awaited()
    use_share(monkeypatch, None)
    await raises(uris.ERROR_SHARE_NOT_FOUND, call("com.deskconn.share.revoke", [SHARE_ID], details))

    share = make_share(owner_id=user.id)
    get_share = use_share(monkeypatch, share)
    await call("com.deskconn.share.revoke", [SHARE_ID], details)
    get_share.assert_awaited_with(db, SHARE_ID)
    get_share.lock.assert_awaited_with(db, share)
    revoked_at = share.revoked_at
    assert revoked_at is not None

    # Again: the time stays.
    await call("com.deskconn.share.revoke", [SHARE_ID], details)
    assert share.revoked_at == revoked_at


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
    owner, machine = OWNER, ROUTER.machine(OWNER)
    with pytest.raises(ApplicationError) as raised:
        await share_backend.create_share(db, data, owner, machine)
    assert raised.value.message == uris.ERROR_SHARE_EXISTS
    db.rollback.assert_awaited()

    # Some other violation: raised as it is, not passed off as share_exists.
    db.execute = AsyncMock(return_value=MagicMock(scalar=lambda: False))
    with pytest.raises(IntegrityError):
        await share_backend.create_share(db, data, owner, machine)


VERIFIER = "v" * 43
SIGNIN_EMAIL = "a@example.com"
AS_USER = {"caller_authid": SIGNIN_EMAIL, "caller_authrole": helpers.ROLE_CRYPTOSIGN_USER}
AS_SHARE_SITE = {"caller_authid": "deskconn-cli", "caller_authrole": helpers.ROLE_ANONYMOUS_CLI}


@pytest.fixture
def sign_ins(monkeypatch):
    """The sign-ins table, in memory; the router answers the key's grant."""
    table = {}

    async def create_sign_in(_, code_hash, challenge, email, expires_at):
        table[code_hash] = SimpleNamespace(challenge=challenge, email=email, expires_at=expires_at)

    async def take_sign_in(_, code_hash):
        return table.pop(code_hash, None)

    monkeypatch.setattr(api.sign_in_backend, "purge_sign_ins", AsyncMock())
    monkeypatch.setattr(api.sign_in_backend, "create_sign_in", create_sign_in)
    monkeypatch.setattr(api.sign_in_backend, "take_sign_in", take_sign_in)
    ROUTER.account(SIGNIN_EMAIL)
    ROUTER.granted = router.Key(
        email=SIGNIN_EMAIL, public_key="ab" * 32, expires_at=datetime(2027, 1, 1, tzinfo=timezone.utc), role=None
    )
    return table


def signin_authorize(call, challenge=None, details=AS_USER):
    return call("com.deskconn.share.signin.authorize", [challenge or helpers.pkce_challenge(VERIFIER)], details)


def signin_redeem(call, code, verifier=VERIFIER, details=AS_SHARE_SITE):
    return call("com.deskconn.share.signin.redeem", [code, verifier, "ab" * 32], details)


@pytest.mark.asyncio
async def test_sign_in_registers_the_key_with_the_verifier_once(call, sign_ins):
    code = (await signin_authorize(call)).args[0]["code"]
    # Only its hash is kept.
    assert list(sign_ins) == [helpers.hash_ticket(code)]

    result = await signin_redeem(call, code)
    assert result.args[0] == {"authid": SIGNIN_EMAIL, "expires_at": "2027-01-01T00:00:00+00:00"}
    # A key of the share site's role, which may only look up shares.
    assert ROUTER.grants == [(SIGNIN_EMAIL, "ab" * 32, helpers.SHARE_SITE_KEY_NAME, helpers.ROLE_SHARE_SITE)]
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))


@pytest.mark.asyncio
async def test_sign_in_refuses_a_wrong_verifier_and_an_expired_code(call, sign_ins):
    code = (await signin_authorize(call)).args[0]["code"]
    # A wrong verifier uses the code up.
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code, verifier="w" * 43))
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, "made-up"))

    code = (await signin_authorize(call)).args[0]["code"]
    sign_ins[helpers.hash_ticket(code)].expires_at = helpers.utcnow()
    await raises(uris.ERROR_SIGN_IN_INVALID, signin_redeem(call, code))
    assert ROUTER.grants == []


@pytest.mark.asyncio
async def test_sign_in_is_authorized_by_users_and_redeemed_by_the_share_site(call, sign_ins):
    with pytest.raises(ApplicationError):
        await signin_authorize(call, challenge="short")
    with pytest.raises(ApplicationError):
        await signin_authorize(call, details=AS_SHARE_SITE)
    code = (await signin_authorize(call)).args[0]["code"]
    with pytest.raises(ApplicationError):
        await signin_redeem(call, code, details=AS_USER)
    assert ROUTER.grants == []


@pytest.mark.asyncio
async def test_sign_in_with_a_key_that_never_expires(call, sign_ins):
    ROUTER.granted = router.Key(email=SIGNIN_EMAIL, public_key="ab" * 32, expires_at=None, role=None)
    code = (await signin_authorize(call)).args[0]["code"]
    assert (await signin_redeem(call, code)).args[0] == {"authid": SIGNIN_EMAIL, "expires_at": None}


@pytest.mark.asyncio
async def test_a_deleted_account_takes_its_shares_and_sign_ins(monkeypatch):
    assert router.ACCOUNT_DELETED in app.topics
    mocks = {name: AsyncMock() for name in ("delete_owned_shares", "forget_recipient")}
    for name, mock in mocks.items():
        monkeypatch.setattr(api.share_backend, name, mock)
    monkeypatch.setattr(api.sign_in_backend, "forget_account", forget_sign_ins := AsyncMock())
    db = MagicMock(commit=AsyncMock())
    account_id = uuid.uuid4()

    await api.component.topics[router.ACCOUNT_DELETED]({"id": str(account_id), "email": "Bob@example.com"}, [], db=db)
    mocks["delete_owned_shares"].assert_awaited_once_with(db, account_id)
    mocks["forget_recipient"].assert_awaited_once_with(db, "bob@example.com")
    forget_sign_ins.assert_awaited_once_with(db, "bob@example.com")
    db.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_deleted_machine_takes_its_shares(monkeypatch):
    assert router.RESOURCE_DELETED in app.topics
    monkeypatch.setattr(api.share_backend, "delete_machine_shares", deleted := AsyncMock())
    db = MagicMock(commit=AsyncMock())
    machine_id = uuid.uuid4()

    await api.component.topics[router.RESOURCE_DELETED]({"id": str(machine_id), "authid": MACHINE}, db=db)
    deleted.assert_awaited_once_with(db, machine_id)
    db.commit.assert_awaited_once()
