"""The queries on a real database: SQLite always, Postgres too with TEST_POSTGRES_URL."""

import asyncio
import uuid
from datetime import timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select

from deskconn import helpers, models, router
from deskconn import schemas as deskconn_schemas
from deskconn.database.backend import cli_login as cli_login_backend
from deskconn.share import helpers as share_helpers
from deskconn.share import models as share_models
from deskconn.share import schemas
from deskconn.share.backend import share as share_backend
from deskconn.share.backend import sign_in as sign_in_backend
from tests.database import database  # noqa: F401 (fixture)

NOW = helpers.utcnow()


def account(email: str) -> router.Account:
    return router.Account(id=uuid.uuid4(), email=email, name=email, verified=True)


def machine(authid: str) -> router.Machine:
    return router.Machine(id=uuid.uuid4(), authid=authid, name=authid, public_key="ab" * 32, realm=str(uuid.uuid4()))


@pytest_asyncio.fixture
async def db(database):  # noqa: F811
    async with database() as session:
        yield session


async def new_share(db, share_id, owner, desktop, recipients=(), asked_for=None, **fields):
    data = schemas.ShareCreate(
        id=share_id,
        desktop_authid=asked_for or desktop.authid,
        content_type="file",
        name="report.pdf",
        recipients=list(recipients),
        auth_token_hash=None if recipients else "ab" * 32,
        not_after=NOW + timedelta(days=1),
        **fields,
    )
    return await share_backend.create_share(db, data, owner, desktop)


@pytest.mark.asyncio
async def test_shares_keep_their_recipients_times_and_machine(db):
    alice, laptop = account("alice@example.com"), machine("machine-1")
    share = await new_share(db, "A" * 22, alice, laptop, ["bob@example.com", "carol@example.com"])
    assert share.recipients == ["bob@example.com", "carol@example.com"]
    assert share.not_after == NOW + timedelta(days=1) and share.not_after.tzinfo is not None
    assert (share.owner_id, share.owner_email) == (alice.id, alice.email)
    assert (share.desktop_id, share.desktop_authid, share.desktop_realm) == (laptop.id, laptop.authid, laptop.realm)

    received = await share_backend.list_received_shares(db, "bob@example.com")
    assert [s.id for s in received] == ["A" * 22]
    assert await share_backend.list_received_shares(db, "dave@example.com") == []
    assert await share_backend.count_active_shares(db, alice.id, helpers.utcnow()) == 1
    machine_shares = await share_backend.list_machine_shares(db, "machine-1", helpers.utcnow())
    assert [s.id for s in machine_shares] == ["A" * 22]


@pytest.mark.asyncio
async def test_a_share_keeps_the_machines_own_authid(db):
    # The router found the machine by the caller's spelling; the machine signs in with its own.
    share = await new_share(db, "A" * 22, account("alice@example.com"), machine("desk-1"), asked_for=" desk-1 ")
    assert share.desktop_authid == "desk-1"


@pytest.mark.asyncio
async def test_a_guest_authid_names_its_recipient(db):
    share = await new_share(db, "A" * 22, account("alice@example.com"), machine("m"), ["bob@example.com"])
    authid = share_helpers.recipient_authid(share.id, "bob@example.com")
    assert "@" not in authid and share_helpers.share_of(authid) == share.id
    assert share.recipient(authid) == "bob@example.com"
    assert share.recipient(share_helpers.recipient_authid(share.id, "eve@example.com")) is None
    assert share.recipient(share_helpers.recipient_authid("B" * 22, "bob@example.com")) is None
    # The owner of a named share opens it as its guest too; a public share has no named guests.
    assert share.recipient(share_helpers.recipient_authid(share.id, "alice@example.com")) == "alice@example.com"
    public = await new_share(db, "B" * 22, account("alice@example.com"), machine("m"))
    assert public.recipient(share_helpers.recipient_authid(public.id, "alice@example.com")) is None


@pytest.mark.asyncio
async def test_a_deleted_recipient_leaves_shares_without_going_public(db):
    alice, laptop = account("alice@example.com"), machine("machine-1")
    await new_share(db, "A" * 22, alice, laptop, ["bob@example.com"])
    await new_share(db, "B" * 22, alice, laptop, ["bob@example.com", "carol@example.com"])

    await share_backend.forget_recipient(db, "bob@example.com")
    await db.commit()

    only_bob = await share_backend.get_share(db, "A" * 22)
    assert only_bob.revoked_at is not None and only_bob.recipients == ["bob@example.com"]
    with_carol = await share_backend.get_share(db, "B" * 22)
    assert with_carol.revoked_at is None and with_carol.recipients == ["carol@example.com"]


@pytest.mark.asyncio
async def test_a_deleted_account_or_machine_takes_its_rows(db):
    alice, bob = account("alice@example.com"), account("bob@example.com")
    laptop, desk = machine("laptop"), machine("desk")
    await new_share(db, "A" * 22, alice, laptop, ["carol@example.com"])
    await new_share(db, "B" * 22, bob, desk)
    await new_share(db, "C" * 22, bob, laptop)
    await sign_in_backend.create_sign_in(db, "hash", "challenge", alice.email, NOW + timedelta(minutes=5))

    await share_backend.delete_owned_shares(db, alice.id)
    await sign_in_backend.forget_account(db, alice.email)
    await db.commit()
    assert (await db.execute(select(share_models.SignIn))).first() is None
    assert (await db.execute(select(share_models.Recipient))).first() is None, "recipients go with their share"

    await share_backend.delete_machine_shares(db, laptop.id)
    await db.commit()
    assert [s.id for s in (await db.execute(select(share_models.Share))).scalars()] == ["B" * 22]


@pytest.mark.asyncio
async def test_downloads_are_counted_on_the_locked_share(db):
    await new_share(db, "A" * 22, account("alice@example.com"), machine("machine-1"))

    share = await share_backend.get_share(db, "A" * 22)
    await share_backend.lock_share(db, share)
    assert await share_backend.count_download(db, share) == 1
    await share_backend.lock_share(db, share)
    await share_backend.release_download(db, share, 1)
    assert (await share_backend.get_share(db, "A" * 22)).downloads == 0


@pytest.mark.asyncio
async def test_the_owner_lock_holds_off_other_writers_on_sqlite(database):  # noqa: F811
    async with database() as db, database() as other:
        if db.get_bind().dialect.name != "sqlite":
            pytest.skip("Postgres locks with an advisory lock")
        alice = account("alice@example.com")

        # No shares yet: the lock still has to hold.
        await share_backend.lock_owner_shares(db, alice.id)
        write = asyncio.create_task(new_share(other, "A" * 22, alice, machine("machine-1")))
        await asyncio.sleep(0.3)
        assert not write.done()
        await db.commit()
        await write


@pytest.mark.asyncio
async def test_a_cli_login_takes_only_its_first_answer(db):
    data = deskconn_schemas.CLILoginCreate(
        device_code_hash=helpers.hash_device_code("device-code"),
        user_code="ABCD-EFGH",
        public_key="aa" * 32,
        hostname="laptop",
        expires_at=helpers.cli_login_expires_at(),
        session_id=1,
    )
    await cli_login_backend.create_cli_login(db, data)
    pending = await cli_login_backend.get_pending_cli_login_by_user_code(db, "abcd-efgh")
    assert pending.expires_at.tzinfo is not None

    assert await cli_login_backend.approve_cli_login(db, pending, "alice@example.com")
    assert not await cli_login_backend.deny_cli_login(db, pending)
    assert not await cli_login_backend.approve_cli_login(db, pending, "bob@example.com")

    db.expire_all()
    answered = await cli_login_backend.get_cli_login_by_device_code(db, "device-code")
    assert answered.status == models.CLILoginStatus.approved and answered.email == "alice@example.com"
    assert await cli_login_backend.get_pending_cli_login_by_user_code(db, "ABCD-EFGH") is None

    # A grant that failed puts it back, for the user to approve again.
    await cli_login_backend.reopen_cli_login(db, pending, "alice@example.com")
    assert await cli_login_backend.get_pending_cli_login_by_user_code(db, "ABCD-EFGH") is not None
