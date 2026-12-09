import enum

from sqlalchemy import BigInteger, Enum, ForeignKey, Integer, Text
from sqlalchemy.orm import mapped_column, relationship

from deskconn.database.types import Id, UtcDateTime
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
    __table_args__ = {"schema": SHARE_SCHEMA}

    # Random, chosen by the sharing client.
    id = mapped_column(Text, primary_key=True)
    content_type = mapped_column(Enum(ContentType, name="content_type", native_enum=False), nullable=False)
    name = mapped_column(Text, nullable=False)
    size = mapped_column(BigInteger)
    # sha256 of the token in a public share's link. The link itself is never sent to us.
    auth_token_hash = mapped_column(Text)
    not_before = mapped_column(UtcDateTime)
    not_after = mapped_column(UtcDateTime, nullable=False)
    # None: unlimited.
    max_downloads = mapped_column(Integer)
    downloads = mapped_column(Integer, nullable=False, server_default="0")
    # Each download started and each given back adds one: the number share.authorize hands a
    # download, and share.release names, is never handed out again.
    download_serial = mapped_column(Integer, nullable=False, server_default="0")
    revoked_at = mapped_column(UtcDateTime)
    created_at = mapped_column(UtcDateTime, nullable=False, default=helpers.utcnow)

    owner_id = mapped_column(Id, ForeignKey(Account.id, ondelete="CASCADE"), nullable=False, index=True)
    desktop_id = mapped_column(Id, ForeignKey(Resource.id, ondelete="CASCADE"), nullable=False, index=True)

    owner = relationship(Account)
    desktop = relationship(Resource)
    # The accounts the share is for, by lowercased email. None: public.
    recipient_rows = relationship(
        "Recipient", cascade="all, delete-orphan", lazy="selectin", order_by="Recipient.email"
    )

    def __init__(self, recipients: list[str] = (), **kwargs):
        super().__init__(**kwargs)
        self.recipient_rows = [Recipient(email=email) for email in recipients]

    @property
    def recipients(self) -> list[str]:
        return [row.email for row in self.recipient_rows]


class Recipient(Base):
    __tablename__ = "share_recipients"
    __table_args__ = {"schema": SHARE_SCHEMA}

    share_id = mapped_column(Text, ForeignKey(Share.id, ondelete="CASCADE"), primary_key=True)
    email = mapped_column(Text, primary_key=True, index=True)


class SignIn(Base):
    """The share site signing in through the web app: a one-time code, until it's redeemed or
    expires."""

    __tablename__ = "sign_ins"
    __table_args__ = {"schema": SHARE_SCHEMA}

    code_hash = mapped_column(Text, primary_key=True)
    challenge = mapped_column(Text, nullable=False)
    expires_at = mapped_column(UtcDateTime, nullable=False, index=True)
    user_id = mapped_column(Id, ForeignKey(Account.id, ondelete="CASCADE"), nullable=False)
