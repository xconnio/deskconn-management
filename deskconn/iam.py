"""The router's accounts (xconn-iam), in its iam schema: read here, never written."""

from sqlalchemy import UUID, DateTime, ForeignKey, MetaData, Text, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import declarative_base, mapped_column

from deskconn import helpers

# Apart from models.Base, so the migrations leave these tables to the router.
Base = declarative_base(metadata=MetaData(schema="iam"))

GRANT = "io.xconn.iam.principal.grant"


class Account(Base):
    __tablename__ = "accounts"

    id = mapped_column(UUID(as_uuid=True), primary_key=True)
    email = mapped_column(Text, nullable=False)
    name = mapped_column(Text, nullable=False)
    verified_at = mapped_column(DateTime(timezone=True))


class Principal(Base):
    __tablename__ = "principals"

    id = mapped_column(UUID(as_uuid=True), primary_key=True)
    account_id = mapped_column(UUID(as_uuid=True), ForeignKey(Account.id), nullable=False)
    public_key = mapped_column(Text, nullable=False)
    expires_at = mapped_column(DateTime(timezone=True))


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
