"""Who may manage a desktop's users: its owner and its admins (desk machine user)."""

import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from xconn.exception import ApplicationError

from deskconn import models, schemas, uris
from deskconn.api import desktop

OWNER_ID, ADMIN_ID, MEMBER_ID = "owner-id", "admin-id", "member-id"
ACCESS_ID = "6f1c1b52-8c1e-4a8e-9a55-5d1c2a1b3c4d"
DESKTOP_ID = "33333333-3333-4333-8333-333333333333"
INVITE_ID = "44444444-4444-4444-8444-444444444444"

USERS = {
    "owner@example.com": SimpleNamespace(id=OWNER_ID, email="owner@example.com"),
    "admin@example.com": SimpleNamespace(id=ADMIN_ID, email="admin@example.com"),
    "member@example.com": SimpleNamespace(id=MEMBER_ID, email="member@example.com"),
    "other@example.com": SimpleNamespace(id="other-id", email="other@example.com"),
}
ROLES = {ADMIN_ID: models.DesktopAccessRole.admin, MEMBER_ID: models.DesktopAccessRole.member}


@pytest.fixture
def desktop_users(monkeypatch):
    """A desktop owned by owner@, with admin@ an admin and member@ a member."""
    db_desktop = SimpleNamespace(id=DESKTOP_ID, user_id=OWNER_ID, authid="machine-1")

    async def user_by_email(_db, email):
        return USERS.get(email)

    async def access_of(_db, _desktop_id, user_id):
        role = ROLES.get(user_id)
        return None if role is None else SimpleNamespace(role=role)

    monkeypatch.setattr(desktop.user_backend, "get_user_by_email", user_by_email)
    monkeypatch.setattr(desktop.desktop_backend, "get_desktop_by_id", AsyncMock(return_value=db_desktop))
    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_desktop_and_user", access_of)

    class Publication:
        def __init__(self, _topic):
            pass

        def args(self, *_):
            return self

        def options(self, **_):
            return self

        def __await__(self):
            return asyncio.sleep(0).__await__()

    monkeypatch.setattr(desktop.component, "_session", SimpleNamespace(publish=Publication))
    return db_desktop


def caller(email):
    return SimpleNamespace(authid=email)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email, allowed",
    [("owner@example.com", True), ("admin@example.com", True), ("member@example.com", False)],
)
async def test_owner_and_admins_revoke_access(monkeypatch, desktop_users, email, allowed):
    access = SimpleNamespace(id=ACCESS_ID, role=models.DesktopAccessRole.member, desktop_id=DESKTOP_ID)
    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_id", AsyncMock(return_value=access))
    revoke = AsyncMock(return_value=["someone@example.com"])
    monkeypatch.setattr(desktop.desktop_backend, "revoke_user_access", revoke)

    handler = desktop.component.procedures["com.deskconn.desktop.access.user.revoke"]
    rs = schemas.DesktopAccessRevoke(access_id=ACCESS_ID)
    if allowed:
        await handler(rs, caller(email), db=object())
        revoke.assert_awaited_once()
    else:
        with pytest.raises(ApplicationError) as error:
            await handler(rs, caller(email), db=object())
        assert error.value.message == uris.ERROR_USER_NOT_AUTHORIZED
        revoke.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_one_revokes_the_owner(monkeypatch, desktop_users):
    access = SimpleNamespace(id=ACCESS_ID, role=models.DesktopAccessRole.owner, desktop_id=DESKTOP_ID)
    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_id", AsyncMock(return_value=access))
    handler = desktop.component.procedures["com.deskconn.desktop.access.user.revoke"]
    with pytest.raises(ApplicationError):
        await handler(schemas.DesktopAccessRevoke(access_id=ACCESS_ID), caller("admin@example.com"), db=object())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email, allowed",
    [("owner@example.com", True), ("admin@example.com", True), ("member@example.com", False)],
)
async def test_owner_and_admins_change_roles(monkeypatch, desktop_users, email, allowed):
    access = SimpleNamespace(id=ACCESS_ID, role=models.DesktopAccessRole.member, desktop_id=DESKTOP_ID, user_id="x")

    async def update(_db, db_access, role):
        db_access.role = role
        return db_access

    monkeypatch.setattr(desktop.desktop_backend, "get_user_access_by_id", AsyncMock(return_value=access))
    monkeypatch.setattr(desktop.desktop_backend, "update_user_access_role", update)
    monkeypatch.setattr(desktop.desktop_backend, "access_authids", AsyncMock(return_value=[]))

    handler = desktop.component.procedures["com.deskconn.desktop.access.user.update"]
    rs = schemas.DesktopAccessRoleUpdate(access_id=ACCESS_ID, role="admin")
    if allowed:
        assert (await handler(rs, caller(email), db=object())).role == models.DesktopAccessRole.admin
    else:
        with pytest.raises(ApplicationError):
            await handler(rs, caller(email), db=object())
        assert access.role == models.DesktopAccessRole.member


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email, allowed",
    [("owner@example.com", True), ("admin@example.com", True), ("member@example.com", False)],
)
async def test_owner_and_admins_list_a_desktops_invitations(monkeypatch, desktop_users, email, allowed):
    invites = [SimpleNamespace(id=INVITE_ID)]
    listed = AsyncMock(return_value=invites)
    monkeypatch.setattr(desktop.desktop_backend, "list_desktop_invites", listed)

    handler = desktop.component.procedures["com.deskconn.desktop.invitation.user.list"]
    rs = schemas.DesktopAccessListRequest(desktop_id=DESKTOP_ID)
    if allowed:
        assert await handler(rs, caller(email), db=object()) is invites
        listed.assert_awaited_once()
    else:
        with pytest.raises(ApplicationError):
            await handler(rs, caller(email), db=object())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "email, allowed",
    [
        ("other@example.com", True),  # the inviter, an admin since demoted or not
        ("owner@example.com", True),
        ("admin@example.com", True),
        ("member@example.com", False),
    ],
)
async def test_inviter_owner_and_admins_cancel_an_invitation(monkeypatch, desktop_users, email, allowed):
    invite = SimpleNamespace(
        id=INVITE_ID, inviter_id="other-id", desktop_id=DESKTOP_ID, status=models.InvitationStatus.pending
    )
    monkeypatch.setattr(desktop.desktop_backend, "get_desktop_invite_by_id", AsyncMock(return_value=invite))
    cancel = AsyncMock()
    monkeypatch.setattr(desktop.desktop_backend, "cancel_desktop_invite", cancel)

    handler = desktop.component.procedures["com.deskconn.desktop.invitation.user.cancel"]
    rs = schemas.InviteCancel(invitation_id=INVITE_ID)
    if allowed:
        await handler(rs, caller(email), db=object())
        cancel.assert_awaited_once()
    else:
        with pytest.raises(ApplicationError):
            await handler(rs, caller(email), db=object())
        cancel.assert_not_awaited()


def invite(**extra):
    now = datetime.now(timezone.utc)
    user = {"id": "55555555-5555-4555-8555-555555555555", "email": "owner@example.com", "name": "Owner"}
    return SimpleNamespace(
        id=INVITE_ID,
        desktop_id=DESKTOP_ID,
        role=models.DesktopAccessRole.member,
        status=models.InvitationStatus.pending,
        expires_at=now,
        created_at=now,
        invitee_user_id="66666666-6666-4666-8666-666666666666",
        inviter=SimpleNamespace(**user),
        **extra,
    )


def test_a_received_invitation_says_who_sent_it():
    received = invite(desktop=SimpleNamespace(id=DESKTOP_ID, name="laptop"))
    dumped = schemas.DesktopInviteInboxGet.model_validate(received).model_dump()
    assert dumped["inviter"]["email"] == "owner@example.com"
    assert dumped["inviter"]["name"] == "Owner"
    assert dumped["desktop"]["name"] == "laptop"


def test_a_desktops_invitation_says_who_was_invited_and_by_whom():
    invitee = SimpleNamespace(id="77777777-7777-4777-8777-777777777777", email="bob@example.com", name="Bob")
    dumped = schemas.DesktopInviteListGet.model_validate(invite(invitee_user=invitee)).model_dump()
    assert dumped["invitee_user"]["email"] == "bob@example.com"
    assert dumped["inviter"]["email"] == "owner@example.com"
