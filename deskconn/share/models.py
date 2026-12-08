import enum

from sqlalchemy import UUID, BigInteger, DateTime, Enum, ForeignKey, Index, Integer, Text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import mapped_column, relationship

from deskconn.iam import Account, Resource
from deskconn.models import Base
from deskconn.share import helpers

SHARE_SCHEMA = "share"


class ContentType(str, enum.Enum):
    file = "file"
    folder = "folder"
    secret = "secret"


class Share(Base):
    """A share. The content stays on the machine."""

    __tablename__ = "shares"
    __table_args__ = (
        # Shares naming a recipient email are looked up by it.
        Index("ix_shares_recipients", "recipients", postgresql_using="gin"),
        {"schema": SHARE_SCHEMA},
    )

    # Random, chosen by the sharing client.
    id = mapped_column(Text, primary_key=True)
    content_type = mapped_column(
        Enum(ContentType, name="content_type", schema=SHARE_SCHEMA, create_type=False), nullable=False
    )
    name = mapped_column(Text, nullable=False)
    size = mapped_column(BigInteger)
    # sha256 of the token in a public share's link. The link itself is never sent to us.
    auth_token_hash = mapped_column(Text)
    # Lowercased emails of the accounts the share is for. Empty: public.
    recipients = mapped_column(ARRAY(Text), nullable=False, server_default="{}")
    not_before = mapped_column(DateTime(timezone=True))
    not_after = mapped_column(DateTime(timezone=True), nullable=False)
    # None: unlimited.
    max_downloads = mapped_column(Integer)
    downloads = mapped_column(Integer, nullable=False, server_default="0")
    # Each download started and each given back adds one: the number share.authorize hands a
    # download, and share.release names, is never handed out again.
    download_serial = mapped_column(Integer, nullable=False, server_default="0")
    revoked_at = mapped_column(DateTime(timezone=True))
    created_at = mapped_column(DateTime(timezone=True), nullable=False, default=helpers.utcnow)

    owner_id = mapped_column(UUID(as_uuid=True), ForeignKey(Account.id, ondelete="CASCADE"), nullable=False, index=True)
    desktop_id = mapped_column(
        UUID(as_uuid=True), ForeignKey(Resource.id, ondelete="CASCADE"), nullable=False, index=True
    )

    owner = relationship(Account)
    desktop = relationship(Resource)


class SignIn(Base):
    """The share site signing in through the web app: a one-time code, until it's redeemed or
    expires."""

    __tablename__ = "sign_ins"
    __table_args__ = {"schema": SHARE_SCHEMA}

    code_hash = mapped_column(Text, primary_key=True)
    challenge = mapped_column(Text, nullable=False)
    expires_at = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    user_id = mapped_column(UUID(as_uuid=True), ForeignKey(Account.id, ondelete="CASCADE"), nullable=False)
