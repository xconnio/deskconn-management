import asyncio
import uuid
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy.dialects import postgresql
from xconn._client.async_ import register_async
from xconn.exception import ApplicationError
from xconn.types import Invocation

from deskconn import helpers, uris
from deskconn.api import auth
from deskconn.database.backend import share as share_backend
from deskconn.database.backend import user as user_backend
from tests.test_core import RegistrationSession, db_depends


@pytest.mark.asyncio
async def test_share_recipient_joins_desktop_realm_as_share_guest(monkeypatch):
    database = object()

    @asynccontextmanager
    async def dependency():
        yield database

    uri = "com.deskconn.account.cryptosign.verify"
    handler = auth.component.procedures[uri]
    monkeypatch.setattr(db_depends(handler), "dependency", dependency)
    user = SimpleNamespace(id="user-id", email="A@example.com", is_verified=True)
    desktop = SimpleNamespace(id="desktop-id", realm="realm-1")
    monkeypatch.setattr(auth.user_backend, "get_user_by_email", AsyncMock(return_value=user))
    principal = SimpleNamespace(share=False)
    monkeypatch.setattr(auth.principal_backend, "get_valid_user_principal", AsyncMock(return_value=principal))
    monkeypatch.setattr(auth.desktop_backend, "get_desktop_by_realm", AsyncMock(return_value=desktop))
    has_access = AsyncMock(return_value=False)
    monkeypatch.setattr(auth.desktop_backend, "has_desktop_access", has_access)
    recipient = AsyncMock(return_value=True)
    monkeypatch.setattr(auth.share_backend, "can_open_desktop_share", recipient)
    session = RegistrationSession()
    await register_async(session, uri, handler)
    verify = session.handlers[uri]

    result = await verify(Invocation([user.email, "ab" * 32, "realm-1"], {}, {}))
    assert result.args == [{"authid": user.email, "authrole": helpers.ROLE_SHARE_GUEST}]
    recipient.assert_awaited_once_with(database, "desktop-id", user.email)

    recipient.return_value = False
    with pytest.raises(ApplicationError) as error:
        await verify(Invocation([user.email, "ab" * 32, "realm-1"], {}, {}))
    assert error.value.uri == uris.ERROR_USER_NOT_AUTHORIZED

    # Access to the desktop wins: a member who is also a recipient stays a member.
    has_access.return_value = True
    monkeypatch.setattr(auth, "desktop_access_role", AsyncMock(return_value="user:member"))
    result = await verify(Invocation([user.email, "ab" * 32, "realm-1"], {}, {}))
    assert result.args[0]["authrole"] == "user:member"

    # The share site's key: never the user's own roles, on the machine or the account.
    principal.share = True
    recipient.return_value = True
    result = await verify(Invocation([user.email, "ab" * 32, "realm-1"], {}, {}))
    assert result.args[0]["authrole"] == helpers.ROLE_SHARE_GUEST
    result = await verify(Invocation([user.email, "ab" * 32, helpers.CLOUD_REALM], {}, {}))
    assert result.args[0]["authrole"] == helpers.ROLE_SHARE_USER
    recipient.return_value = False
    with pytest.raises(ApplicationError) as error:
        await verify(Invocation([user.email, "ab" * 32, "realm-1"], {}, {}))
    assert error.value.uri == uris.ERROR_USER_NOT_AUTHORIZED


@pytest.mark.asyncio
async def test_deleting_a_user_forgets_them_as_a_recipient_first(monkeypatch):
    order = []
    for name in ("delete_user_desktop_access", "delete_user_desktops"):
        monkeypatch.setattr(user_backend.desktop_backend, name, AsyncMock())
    monkeypatch.setattr(user_backend.device_backend, "delete_user_devices", AsyncMock())
    owned = AsyncMock(return_value=[("theirs", "machine-1")])
    monkeypatch.setattr(user_backend.share_backend, "live_owned_shares", owned)

    def forget_recipient(db, email):
        order.append(("forget", email))
        return [("only-for-them", "machine-2")]

    monkeypatch.setattr(user_backend.share_backend, "forget_recipient", AsyncMock(side_effect=forget_recipient))
    db = MagicMock(delete=AsyncMock(side_effect=lambda u: order.append(("delete", u.email))), commit=AsyncMock())

    stopped = await user_backend.delete_user(db, SimpleNamespace(id="user-id", email="A@example.com"))
    # Before the user goes, in the same transaction. (The SQL runs against Postgres in
    # deskconn-share's make e2e.)
    assert order == [("forget", "A@example.com"), ("delete", "A@example.com")]
    db.commit.assert_awaited_once()
    # Both kinds of stopped share, for their machines to be told.
    assert stopped == [("theirs", "machine-1"), ("only-for-them", "machine-2")]


def test_forget_recipient_matches_exactly_and_revokes_shares_only_for_them():
    statements = []

    class Db:
        async def execute(self, stmt):
            statements.append(str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})))
            return MagicMock(all=lambda: [("s1", "machine-1")])

    assert asyncio.run(share_backend.forget_recipient(Db(), "A@Example.com")) == [("s1", "machine-1")]
    revoke, update = statements
    assert revoke.startswith("UPDATE share.shares SET revoked_at=now()")
    assert "recipients = ARRAY['A@Example.com']" in revoke and "RETURNING" in revoke
    assert "array_remove(share.shares.recipients, 'A@Example.com')" in update
    assert "@>" in update and "recipients != ARRAY['A@Example.com']" in update


def test_share_guest_login_needs_an_owner_who_may_still_share():
    statements = []

    class Db:
        async def execute(self, stmt):
            statements.append(str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})))
            return MagicMock(scalar=lambda: True)

    desktop_id = uuid.UUID(int=1)
    assert asyncio.run(share_backend.can_open_desktop_share(Db(), desktop_id, "a@example.com"))
    (query,) = statements
    # A sharer who lost admin can't share the machine: their recipients can't log in to it either.
    assert "desktop_user_access.user_id = share.shares.owner_id" in query
    assert "role IN ('owner', 'admin')" in query


def test_deleted_accounts_shares_include_others_on_its_machines():
    statements = []

    class Db:
        async def execute(self, stmt):
            statements.append(str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True})))
            return MagicMock(all=lambda: [])

    asyncio.run(share_backend.live_owned_shares(Db(), uuid.UUID(int=1)))
    (query,) = statements
    # Their own shares, and other admins' on the machines that go with the account.
    assert "share.shares.owner_id = " in query and " OR deskconn.desktops.user_id = " in query
