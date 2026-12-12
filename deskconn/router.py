"""The router's accounts (xconn-iam), asked through its procedures: its database is its own."""

from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from xconn.exception import ApplicationError
from xconn.async_client import AsyncSession

PREFIX = "io.xconn.iam"
# The router's own session, which checks share tickets and forwards machines' calls.
ROLE = "xconn.iam"
ACCOUNT_DELETED = f"{PREFIX}.account.on_delete"
RESOURCE_DELETED = f"{PREFIX}.resource.on_delete"

_NOT_FOUND = {
    "io.xconn.error.user_not_found",
    "io.xconn.error.user_not_verified",
    "io.xconn.error.principal_not_found",
    "io.xconn.error.resource_not_found",
    "io.xconn.error.access_not_found",
}


@dataclass(frozen=True)
class Account:
    id: UUID
    email: str
    name: str
    verified: bool


@dataclass(frozen=True)
class Machine:
    id: UUID
    authid: str
    name: str
    # Recipients check the machine's key exchange signature with it.
    public_key: str
    realm: str


@dataclass(frozen=True)
class Key:
    email: str
    public_key: str
    expires_at: datetime | None
    # Set for a key granted for one purpose, such as the share site's.
    role: str | None

    def expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now


async def _call(session: AsyncSession, procedure: str, *args, **kwargs):
    """The result, or None when the router reports it not found."""
    try:
        reply = await session.call(f"{PREFIX}.{procedure}").args(*args).kwargs(**kwargs)
    except ApplicationError as error:
        if error.uri in _NOT_FOUND:
            return None
        raise
    return reply.args[0] if reply.args else None


def _time(ms: int | None) -> datetime | None:
    return datetime.fromtimestamp(ms / 1000, timezone.utc) if ms is not None else None


def _account(value: dict) -> Account:
    return Account(id=UUID(value["id"]), email=value["email"], name=value["name"], verified=value["verified"])


def _machine(value: dict) -> Machine:
    return Machine(
        id=UUID(value["id"]),
        authid=value["authid"],
        name=value["name"],
        public_key=value["public_key"],
        realm=value["realm"],
    )


async def account(session: AsyncSession, email: str) -> Account | None:
    value = await _call(session, "account.get", email=email.lower())
    return _account(value) if value else None


async def keys(session: AsyncSession, email: str) -> list[Key]:
    values = await _call(session, "principal.list", email=email.lower()) or []
    return [_key(email.lower(), value) for value in values]


async def key(session: AsyncSession, public_key: str) -> Key | None:
    value = await _call(session, "principal.lookup", public_key.lower())
    return _key(value["account"]["email"], value) if value else None


def _key(email: str, value: dict) -> Key:
    return Key(
        email=email,
        public_key=value["public_key"],
        expires_at=_time(value.get("expires_at")),
        role=value.get("role"),
    )


async def machine(session: AsyncSession, *, id: UUID | None = None, authid: str | None = None) -> Machine | None:
    value = await _call(session, "resource.lookup", str(id) if id else None, authid)
    return _machine(value) if value else None


async def role(session: AsyncSession, machine_id: UUID, email: str) -> str | None:
    value = await _call(session, "resource.access.get", str(machine_id), email=email.lower())
    return value["role"] if value else None


async def grant(session: AsyncSession, email: str, public_key: str, name: str, role: str | None = None) -> Key:
    reply = await session.call(f"{PREFIX}.principal.grant").args(email, public_key, name, role)
    return _key(email.lower(), reply.args[0])
