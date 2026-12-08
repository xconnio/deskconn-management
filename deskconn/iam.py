"""The router's accounts (xconn-iam), in its iam schema: read here, never written."""

from sqlalchemy import UUID, DateTime, ForeignKey, Text, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import mapped_column

from deskconn import helpers
from deskconn.models import Base

SCHEMA = "iam"
GRANT = "io.xconn.iam.principal.grant"
# The router's own session, which checks share tickets and forwards machines' calls.
ROLE = "xconn.iam"


class Account(Base):
    __tablename__ = "accounts"
    __table_args__ = {"schema": SCHEMA}

    id = mapped_column(UUID(as_uuid=True), primary_key=True)
    email = mapped_column(Text, nullable=False)
    name = mapped_column(Text, nullable=False)
    verified_at = mapped_column(DateTime(timezone=True))

    @hybrid_property
    def is_verified(self) -> bool:
        return self.verified_at is not None

    @is_verified.inplace.expression
    @classmethod
    def _is_verified(cls):
        return cls.verified_at.is_not(None)


class Principal(Base):
    __tablename__ = "principals"
    __table_args__ = {"schema": SCHEMA}

    id = mapped_column(UUID(as_uuid=True), primary_key=True)
    account_id = mapped_column(UUID(as_uuid=True), ForeignKey(Account.id), nullable=False)
    public_key = mapped_column(Text, nullable=False)
    # None: never (a device's key).
    expires_at = mapped_column(DateTime(timezone=True))


class Resource(Base):
    """A machine."""

    __tablename__ = "resources"
    __table_args__ = {"schema": SCHEMA}

    id = mapped_column(UUID(as_uuid=True), primary_key=True)
    authid = mapped_column(Text, nullable=False)
    name = mapped_column(Text, nullable=False)
    # The machine's key: recipients check its key exchange signature with it.
    public_key = mapped_column(Text, nullable=False)
    realm = mapped_column(Text, nullable=False)


class Access(Base):
    __tablename__ = "access"
    __table_args__ = {"schema": SCHEMA}

    resource_id = mapped_column(UUID(as_uuid=True), ForeignKey(Resource.id), primary_key=True)
    account_id = mapped_column(UUID(as_uuid=True), ForeignKey(Account.id), primary_key=True)
    # owner, admin or member.
    role = mapped_column(Text, nullable=False)


def unexpired():
    return or_(Principal.expires_at.is_(None), Principal.expires_at > helpers.utcnow())


async def key_exists(db: AsyncSession, public_key: str) -> bool:
    # An expired key is replaced when granted again.
    stmt = select(Principal.id).where(Principal.public_key == public_key.lower(), unexpired())
    return (await db.execute(stmt)).first() is not None


async def account_key(db: AsyncSession, email: str, public_key: str) -> Principal | None:
    stmt = (
        select(Principal)
        .join(Account)
        .where(Principal.public_key == public_key.lower(), func.lower(Account.email) == email.lower(), unexpired())
    )
    return (await db.execute(stmt)).scalar()
