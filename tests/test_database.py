"""The queries on a real database: SQLite always, Postgres too with TEST_POSTGRES_URL."""

import asyncio
import uuid
from datetime import timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select, text

from deskconn import helpers, iam, models
from deskconn import schemas as deskconn_schemas
from deskconn.database.backend import cli_login as cli_login_backend
from deskconn.share import models as share_models
from deskconn.share import schemas
from deskconn.share.backend import share as share_backend
from deskconn.share.backend import sign_in as sign_in_backend
from deskconn.share.backend import user as user_backend
from tests.database import database  # noqa: F401 (fixture)

NOW = helpers.utcnow()


class Router:
    """Writes the router's tables the way xconn-iam stores them on each backend."""

    def __init__(self, db):
        self.db = db
        self.sqlite = db.get_bind().dialect.name == "sqlite"
        self.prefix = "" if self.sqlite else "iam."

    def value(self, value):
        if isinstance(value, uuid.UUID):
            return str(value) if self.sqlite else value
        if hasattr(value, "timestamp"):
            return int(value.timestamp() * 1000) if self.sqlite else value
        return value

    async def insert(self, table, **columns):
        names = ", ".join(columns)
        params = ", ".join(f":{name}" for name in columns)
        values = {name: self.value(value) for name, value in columns.items()}
        await self.db.execute(text(f"INSERT INTO {self.prefix}{table} ({names}) VALUES ({params})"), values)
        await self.db.commit()

    async def account(self, email, verified=True):
        account_id = uuid.uuid4()
        await self.insert(
            "accounts",
            id=account_id,
            email=email,
            name=email,
            verified_at=NOW if verified else None,
            created_at=NOW,
            updated_at=NOW,
            version=1,
        )
        return account_id

    async def principal(self, account_id, public_key, expires_at=None):
        await self.insert(
            "principals",
            id=uuid.uuid4(),
            account_id=account_id,
            public_key=public_key,
            created_at=NOW,
            issued_at=NOW,
            expires_at=expires_at,
        )

    async def machine(self, owner_id, authid):
        resource_id = uuid.uuid4()
        await self.insert(
            "resources",
            id=resource_id,
            owner_id=owner_id,
            name=authid,
            authid=authid,
            public_key=f"key-{authid}",
            realm=f"realm-{authid}",
            created_at=NOW,
            updated_at=NOW,
            version=1,
        )
        await self.insert("access", resource_id=resource_id, account_id=owner_id, role="owner", created_at=NOW)
        return resource_id

    async def delete_account(self, account_id):
        await self.db.execute(text(f"DELETE FROM {self.prefix}accounts WHERE id = :id"), {"id": self.value(account_id)})
        await self.db.commit()


@pytest_asyncio.fixture
async def db(database):  # noqa: F811
    async with database() as session:
        yield session


async def new_share(db, share_id, owner, machine, recipients=(), **fields):
    data = schemas.ShareCreate(
        id=share_id,
        desktop_authid="m",
        content_type="file",
        name="report.pdf",
        recipients=list(recipients),
        auth_token_hash=None if recipients else "ab" * 32,
        not_after=NOW + timedelta(days=1),
        **fields,
    )
    owner_row = await user_backend.get_user_by_id(db, owner)
    machine_row = await db.get(iam.Resource, machine)
    return await share_backend.create_share(db, data, owner_row, machine_row)


@pytest.mark.asyncio
async def test_router_accounts_and_keys_read_back(db):
    router = Router(db)
    alice = await router.account("alice@example.com")
    await router.account("bob@example.com", verified=False)
    await router.principal(alice, "aa" * 32)
    await router.principal(alice, "bb" * 32, expires_at=NOW - timedelta(minutes=1))
    await router.principal(alice, "cc" * 32, expires_at=NOW + timedelta(days=1))

    user = await user_backend.get_verified_user(db, "alice@example.com")
    assert user.id == alice and user.verified_at.tzinfo is not None
    assert await user_backend.get_user_public_keys(db, alice, helpers.utcnow()) == ["aa" * 32, "cc" * 32]
    assert await iam.account_key(db, "Alice@Example.com", "CC" * 32) is not None
    assert await iam.account_key(db, "alice@example.com", "bb" * 32) is None
    assert not await iam.key_exists(db, "bb" * 32)
    assert not (await user_backend.get_user_by_email(db, "bob@example.com")).is_verified


@pytest.mark.asyncio
async def test_shares_keep_their_recipients_and_times(db):
    router = Router(db)
    alice = await router.account("alice@example.com")
    machine = await router.machine(alice, "machine-1")

    share = await new_share(db, "A" * 22, alice, machine, ["bob@example.com", "carol@example.com"])
    assert share.recipients == ["bob@example.com", "carol@example.com"]
    assert share.not_after == NOW + timedelta(days=1) and share.not_after.tzinfo is not None
    assert share.desktop.authid == "machine-1" and share.owner_can_share

    received = await share_backend.list_received_shares(db, "bob@example.com")
    assert [s.id for s in received] == ["A" * 22]
    assert await share_backend.list_received_shares(db, "dave@example.com") == []
    assert await share_backend.count_active_shares(db, alice, helpers.utcnow()) == 1


@pytest.mark.asyncio
async def test_a_deleted_recipient_leaves_shares_without_going_public(db):
    router = Router(db)
    alice = await router.account("alice@example.com")
    machine = await router.machine(alice, "machine-1")
    await new_share(db, "A" * 22, alice, machine, ["bob@example.com"])
    await new_share(db, "B" * 22, alice, machine, ["bob@example.com", "carol@example.com"])

    await share_backend.forget_recipient(db, "bob@example.com")

    only_bob = await share_backend.get_share(db, "A" * 22)
    assert only_bob.revoked_at is not None and only_bob.recipients == ["bob@example.com"]
    with_carol = await share_backend.get_share(db, "B" * 22)
    assert with_carol.revoked_at is None and with_carol.recipients == ["carol@example.com"]


@pytest.mark.asyncio
async def test_a_deleted_account_takes_its_shares_and_sign_ins(db):
    router = Router(db)
    alice = await router.account("alice@example.com")
    machine = await router.machine(alice, "machine-1")
    await new_share(db, "A" * 22, alice, machine, ["bob@example.com"])
    await sign_in_backend.create_sign_in(
        db, "hash", "challenge", await user_backend.get_user_by_id(db, alice), NOW + timedelta(minutes=5)
    )

    await router.delete_account(alice)

    for table in (share_models.Share, share_models.Recipient, share_models.SignIn):
        assert (await db.execute(select(table))).first() is None


@pytest.mark.asyncio
async def test_downloads_are_counted_on_the_locked_share(db):
    router = Router(db)
    alice = await router.account("alice@example.com")
    machine = await router.machine(alice, "machine-1")
    await new_share(db, "A" * 22, alice, machine)

    share = await share_backend.get_machine_share(db, "A" * 22, "machine-1")
    assert await share_backend.count_download(db, share) == 1
    share = await share_backend.get_machine_share(db, "A" * 22, "machine-1")
    await share_backend.release_download(db, share, 1)
    assert (await share_backend.get_share(db, "A" * 22)).downloads == 0


@pytest.mark.asyncio
async def test_the_owner_lock_holds_off_other_writers_on_sqlite(database):  # noqa: F811
    async with database() as db, database() as other:
        if db.get_bind().dialect.name != "sqlite":
            pytest.skip("Postgres locks with an advisory lock")
        router = Router(db)
        alice = await router.account("alice@example.com")
        machine = await router.machine(alice, "machine-1")

        # No shares yet: the lock still has to hold.
        await share_backend.lock_owner_shares(db, alice)
        write = asyncio.create_task(new_share(other, "A" * 22, alice, machine))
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
