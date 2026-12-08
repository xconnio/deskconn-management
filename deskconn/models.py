import enum
import uuid

from sqlalchemy import (
    BigInteger,
    Index,
    Enum,
    ForeignKey,
    Text,
    DateTime,
    Boolean,
    Integer,
    UUID,
    UniqueConstraint,
    MetaData,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import relationship, declarative_base, mapped_column

from deskconn import helpers


DESKCONN_SCHEMA = "deskconn"
# deskconn-share's table, kept apart from the account's own.
SHARE_SCHEMA = "share"

metadata = MetaData(schema=DESKCONN_SCHEMA)
Base = declarative_base(metadata=metadata)


class DesktopAccessRole(str, enum.Enum):
    owner = "owner"
    admin = "admin"
    member = "member"


class InvitationStatus(str, enum.Enum):
    pending = "pending"
    accepted = "accepted"
    rejected = "rejected"
    expired = "expired"


class ContentType(str, enum.Enum):
    file = "file"
    folder = "folder"
    secret = "secret"


class CLILoginStatus(str, enum.Enum):
    pending = "pending"
    approved = "approved"
    denied = "denied"


class User(Base):
    __tablename__ = "users"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = mapped_column(Text, unique=True, nullable=False)
    password = mapped_column(Text, nullable=False)
    name = mapped_column(Text, nullable=False)
    salt = mapped_column(Text)
    otp_hash = mapped_column(Text)
    otp_expires_at = mapped_column(DateTime(timezone=True))
    otp_purpose = mapped_column(Text, server_default=None)
    otp_last_sent_at = mapped_column(DateTime(timezone=True), server_default=func.now())
    otp_send_count = mapped_column(Integer, server_default="0")
    otp_window_started_at = mapped_column(DateTime(timezone=True), server_default=func.now())
    otp_verify_attempts = mapped_column(Integer, server_default="0")
    is_verified = mapped_column(Boolean, default=False)
    # The PBKDF2 iterations password was derived with (see helpers.ITERATIONS).
    password_iterations = mapped_column(
        Integer, nullable=False, default=helpers.ITERATIONS, server_default=str(helpers.LEGACY_ITERATIONS)
    )

    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    devices = relationship("Device", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    desktops = relationship("Desktop", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    principals = relationship("Principal", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    cli_logins = relationship("CLILogin", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)

    desktop_user_accesses = relationship(
        "DesktopUserAccess", back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )

    desktop_invites_sent = relationship(
        "DesktopInvite",
        back_populates="inviter",
        passive_deletes=True,
        foreign_keys="DesktopInvite.inviter_id",
    )
    desktop_invites_received = relationship(
        "DesktopInvite",
        back_populates="invitee_user",
        passive_deletes=True,
        foreign_keys="DesktopInvite.invitee_user_id",
    )


class Principal(Base):
    __tablename__ = "principals"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    public_key = mapped_column(Text, nullable=False, index=True)

    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)
    expires_at = mapped_column(DateTime(timezone=True), nullable=False)
    # The share site's key (deskconn-share): it may only open shares, never act for the account.
    share = mapped_column(Boolean, nullable=False, default=False, server_default="false")

    user_id = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    user = relationship("User", back_populates="principals", passive_deletes=True)


class Device(Base):
    __tablename__ = "devices"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    device_id = mapped_column(Text, unique=True, nullable=False)
    name = mapped_column(Text)
    public_key = mapped_column(Text, nullable=False, index=True)

    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    user_id = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    user = relationship("User", back_populates="devices", passive_deletes=True)


class Desktop(Base):
    __tablename__ = "desktops"

    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_desktop_user_name"),)

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    authid = mapped_column(Text, unique=True, nullable=False)
    name = mapped_column(Text, nullable=False)
    public_key = mapped_column(Text, nullable=False, index=True)
    realm = mapped_column(Text, nullable=False, unique=True)

    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    user_id = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    user = relationship("User", back_populates="desktops", passive_deletes=True)

    user_accesses = relationship(
        "DesktopUserAccess", back_populates="desktop", cascade="all, delete-orphan", passive_deletes=True
    )
    invites = relationship(
        "DesktopInvite", back_populates="desktop", cascade="all, delete-orphan", passive_deletes=True
    )


class DesktopUserAccess(Base):
    __tablename__ = "desktop_user_access"

    __table_args__ = (UniqueConstraint("desktop_id", "user_id", name="uq_desktop_user_access"),)

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    role = mapped_column(Enum(DesktopAccessRole, name="desktop_access_role", schema=DESKCONN_SCHEMA), nullable=False)

    desktop_id = mapped_column(
        UUID(as_uuid=True), ForeignKey("desktops.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    desktop = relationship("Desktop", back_populates="user_accesses")
    user = relationship("User", back_populates="desktop_user_accesses")


class DesktopInvite(Base):
    __tablename__ = "desktop_invites"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    role = mapped_column(Enum(DesktopAccessRole, name="desktop_access_role", schema=DESKCONN_SCHEMA), nullable=False)
    status = mapped_column(
        Enum(InvitationStatus, name="invitation_status", schema=DESKCONN_SCHEMA),
        nullable=False,
        default=InvitationStatus.pending.value,
    )

    accepted_at = mapped_column(DateTime(timezone=True))
    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)
    expires_at = mapped_column(DateTime(timezone=True), nullable=False)

    desktop_id = mapped_column(
        UUID(as_uuid=True), ForeignKey("desktops.id", ondelete="CASCADE"), nullable=False, index=True
    )
    inviter_id = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    invitee_user_id = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )

    desktop = relationship("Desktop", back_populates="invites")
    inviter = relationship("User", foreign_keys=[inviter_id], back_populates="desktop_invites_sent")
    invitee_user = relationship("User", foreign_keys=[invitee_user_id], back_populates="desktop_invites_received")


class CLILogin(Base):
    """A browser login started by the CLI, until the CLI polls for its answer or it expires."""

    __tablename__ = "cli_logins"

    id = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # sha256 of the code only the CLI holds, so the table can't be used to poll.
    device_code_hash = mapped_column(Text, unique=True, nullable=False)
    user_code = mapped_column(Text, unique=True, nullable=False)
    public_key = mapped_column(Text, nullable=False)
    hostname = mapped_column(Text, nullable=False)
    purpose = mapped_column(Text, nullable=False, default="login", server_default="login")
    status = mapped_column(
        Enum(CLILoginStatus, name="cli_login_status", schema=DESKCONN_SCHEMA),
        nullable=False,
        default=CLILoginStatus.pending.value,
    )
    expires_at = mapped_column(DateTime(timezone=True), nullable=False)
    created_at = mapped_column(DateTime(timezone=True), default=helpers.utcnow)

    # The WAMP session that started it: one pending login per session.
    session_id = mapped_column(BigInteger, nullable=False)

    user_id = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    user = relationship("User", back_populates="cli_logins", passive_deletes=True)


class Share(Base):
    """A share of deskconn-share, which owns this table. The content stays on the desktop."""

    __tablename__ = "shares"
    __table_args__ = (
        # Shares naming a recipient email are looked up by it.
        Index("ix_shares_recipients", "recipients", postgresql_using="gin"),
        {"schema": SHARE_SCHEMA},
    )

    # Random, chosen by the sharing client.
    id = mapped_column(Text, primary_key=True)
    content_type = mapped_column(Enum(ContentType, name="content_type", schema=SHARE_SCHEMA), nullable=False)
    name = mapped_column(Text, nullable=False)
    size = mapped_column(BigInteger)
    # sha256 of the token in a public share's link. The link itself is never sent to us.
    auth_token_hash = mapped_column(Text)
    # Emails of the users the share is for, matched exactly. Empty: a public share.
    recipients = mapped_column(ARRAY(Text), nullable=False, server_default="{}")
    not_before = mapped_column(DateTime(timezone=True))
    not_after = mapped_column(DateTime(timezone=True), nullable=False)
    # None: unlimited.
    max_downloads = mapped_column(Integer)
    downloads = mapped_column(Integer, nullable=False, server_default="0")
    # Bumped on each download and release: a download's number is never reused.
    download_serial = mapped_column(Integer, nullable=False, server_default="0")
    revoked_at = mapped_column(DateTime(timezone=True))
    created_at = mapped_column(DateTime(timezone=True), nullable=False, default=helpers.utcnow)

    owner_id = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{DESKCONN_SCHEMA}.users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    desktop_id = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{DESKCONN_SCHEMA}.desktops.id", ondelete="CASCADE"), nullable=False, index=True
    )


class ShareSignIn(Base):
    """The share site signing in through the web app (deskconn-share's api/sign_in.py), which owns
    this table: a one-time code, until the share site redeems it or it expires."""

    __tablename__ = "sign_ins"
    __table_args__ = {"schema": SHARE_SCHEMA}

    # sha256 of the code, which only the web app and the share site see.
    code_hash = mapped_column(Text, primary_key=True)
    # base64url(sha256(verifier)): only the share site's tab that started it holds the verifier.
    challenge = mapped_column(Text, nullable=False)
    expires_at = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    user_id = mapped_column(
        UUID(as_uuid=True), ForeignKey(f"{DESKCONN_SCHEMA}.users.id", ondelete="CASCADE"), nullable=False
    )
